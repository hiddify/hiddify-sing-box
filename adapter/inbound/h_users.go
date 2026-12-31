package inbound

import (
	"io"
	"sync"

	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

// ErrUserRemoved ends the connections of a user that a hot reload removed.
var ErrUserRemoved = E.New("user removed")

// Users are the users of an inbound whose list can change while it runs.
//
// A protocol library knows a user by a number. With the position in the list as that number, a
// changed list would give the connections of one user to another. Here a number stays with its user,
// and is never given to anyone else: a session that outlives its user (QUIC, multiplex) is refused.
type Users struct {
	access  sync.Mutex
	numbers map[userKey]int
	names   map[string]int
	users   map[int]*liveUser
	next    int
	byName  bool // the name is a part of the login, see NewUsersByName
}

// userKey is what makes a user: with another secret it is another user, and the old secret ends. With only another name it is the same
// user: a session (QUIC, multiplex) goes on, because the client knows nothing of the name and would wait on a refused session until it
// times out. The connections inside it end, so the rules for the new name count at once.
type userKey struct {
	name   string
	secret string
}

type liveUser struct {
	name        string
	connections map[*liveConnection]struct{}
}

type liveConnection struct {
	closer io.Closer
}

// NewUsers numbers the users of a new inbound: their positions in the list.
func NewUsers(names []string, secrets []string) (*Users, []int) {
	users := &Users{numbers: make(map[userKey]int), users: make(map[int]*liveUser)}
	numbers, apply := users.Update(names, secrets)
	apply()
	return users, numbers
}

// NewUsersByName is NewUsers for a protocol whose login has the name: another name is another user, also with the same
// secret, and who signed in as the one who is gone does not go on as the new one.
func NewUsersByName(names []string, secrets []string) (*Users, []int) {
	users, numbers := NewUsers(names, secrets)
	users.byName = true
	return users, numbers
}

// Update numbers the users of a new list: give the numbers to the protocol library, then call apply.
// Only apply ends the users who are gone, with their connections, so a list the library refuses
// changes nothing, and nobody comes back in between.
func (u *Users) Update(names []string, secrets []string) (numbers []int, apply func()) {
	u.access.Lock()
	defer u.access.Unlock()
	list := make(map[userKey]int, len(names))
	numbers = make([]int, len(names))
	wanted := make(map[userKey]bool, len(names))
	for i, name := range names {
		wanted[userKey{name, secrets[i]}] = true
	}
	renamed := make(map[string]int) // by secret, users whose name is gone
	for key, number := range u.numbers {
		if !u.byName && !wanted[key] && key.secret != "" {
			renamed[key.secret] = number
		}
	}
	for i, name := range names {
		key := userKey{name, secrets[i]}
		number, loaded := list[key]
		if !loaded {
			number, loaded = u.numbers[key]
		}
		if !loaded {
			number, loaded = renamed[key.secret]
			delete(renamed, key.secret) // for one of them, if several have this secret now
		}
		if !loaded {
			number = u.next
			u.next++
			u.users[number] = &liveUser{name: name, connections: make(map[*liveConnection]struct{})}
		}
		list[key] = number
		numbers[i] = number
	}
	return numbers, func() { u.apply(list) }
}

func (u *Users) apply(list map[userKey]int) {
	u.access.Lock()
	defer u.access.Unlock()
	u.numbers = list
	u.names = make(map[string]int, len(list))
	stay := make(map[int]bool, len(list))
	for key, number := range list {
		u.names[key.name] = number
		stay[number] = true
		if user := u.users[number]; user.name != key.name {
			user.name = key.name
			user.disconnect()
		}
	}
	for number, user := range u.users {
		if stay[number] {
			continue
		}
		delete(u.users, number)
		user.disconnect()
	}
}

// Enter notes a connection of a user, to end it when the user goes. It returns the user's name and
// the close handler to use from now on, or false when the user is not there any more.
func (u *Users) Enter(number int, connection io.Closer, onClose N.CloseHandlerFunc) (string, N.CloseHandlerFunc, bool) {
	u.access.Lock()
	defer u.access.Unlock()
	user, loaded := u.users[number]
	if !loaded {
		return "", onClose, false
	}
	entry := &liveConnection{connection}
	user.connections[entry] = struct{}{}
	return user.name, func(err error) {
		u.access.Lock()
		delete(user.connections, entry)
		u.access.Unlock()
		if onClose != nil {
			onClose(err)
		}
	}, true
}

// Find returns the number of a user by name and secret.
func (u *Users) Find(name string, secret string) (int, bool) {
	u.access.Lock()
	defer u.access.Unlock()
	number, loaded := u.numbers[userKey{name, secret}]
	return number, loaded
}

// Number returns the number of a user by name, for a protocol library that knows users by name.
func (u *Users) Number(name string) (int, bool) {
	u.access.Lock()
	defer u.access.Unlock()
	number, loaded := u.names[name]
	return number, loaded
}

// Name returns the name of a user, or "" when the user is not there any more.
func (u *Users) Name(number int) string {
	u.access.Lock()
	defer u.access.Unlock()
	if user, loaded := u.users[number]; loaded {
		return user.name
	}
	return ""
}

// Disconnect ends the connections of a user who stays.
func (u *Users) Disconnect(number int) {
	u.access.Lock()
	defer u.access.Unlock()
	if user, loaded := u.users[number]; loaded {
		user.disconnect()
	}
}

func (u *liveUser) disconnect() {
	for connection := range u.connections {
		go connection.closer.Close() // TLS says goodbye first, for seconds when nobody reads
	}
}

// EnterName is Enter for a protocol library that knows users by name.
func (u *Users) EnterName(name string, connection io.Closer) (N.CloseHandlerFunc, bool) {
	number, loaded := u.Number(name)
	if !loaded {
		return nil, false
	}
	_, onClose, loaded := u.Enter(number, connection, nil)
	return onClose, loaded
}

// Count is the number of connections that are open.
func (u *Users) Count() int {
	u.access.Lock()
	defer u.access.Unlock()
	var count int
	for _, user := range u.users {
		count += len(user.connections)
	}
	return count
}
