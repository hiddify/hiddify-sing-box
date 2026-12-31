package inbound

import (
	"context"
	"io"
	"sync/atomic"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	N "github.com/sagernet/sing/common/network"
)

// Logins are the users of an inbound that checks them with an auth.Authenticator, which says only the
// name of who came in. A connection keeps the list its login was checked with, so a login with a
// password that changes meanwhile does not count as one with the new password.
type Logins struct {
	users *Users
	list  atomic.Pointer[loginList]
}

type loginList struct {
	authenticator *auth.Authenticator
	numbers       map[string]int
	unique        bool // no name has two passwords
}

type loginKey struct{}

// login holds the list until its connection comes: a context lives as long as the connection, and with it
// every list there was would stay in memory.
type login struct{ list atomic.Pointer[loginList] }

func NewLogins(users []auth.User) *Logins {
	l := &Logins{}
	var numbers []int
	l.users, numbers = NewUsersByName(loginUsers(users))
	l.list.Store(newLoginList(users, numbers))
	return l
}

func loginUsers(users []auth.User) (names []string, secrets []string) {
	return common.Map(users, func(it auth.User) string { return it.Username }),
		common.Map(users, func(it auth.User) string { return it.Password })
}

func newLoginList(users []auth.User, numbers []int) *loginList {
	list := &loginList{authenticator: auth.NewAuthenticator(users), numbers: make(map[string]int, len(users))}
	for i, user := range users {
		list.numbers[user.Username] = numbers[i]
	}
	list.unique = len(list.numbers) == len(users)
	return list
}

// Authenticator returns what checks one login, nil without users, and the context for what it opens.
func (l *Logins) Authenticator(ctx context.Context) (context.Context, *auth.Authenticator) {
	list := l.list.Load()
	if list.authenticator == nil {
		if ctx.Value(loginKey{}) != nil { // of the inbound that has this one as its detour: it is not a login here
			ctx = context.WithValue(ctx, loginKey{}, (*login)(nil))
		}
		return ctx, nil
	}
	checked := new(login)
	checked.list.Store(list)
	return context.WithValue(ctx, loginKey{}, checked), list.authenticator
}

// Enter is Users.Enter for the login of ctx, which is good for one connection. Without a login the
// connection has no user.
func (l *Logins) Enter(ctx context.Context, conn io.Closer, onClose N.CloseHandlerFunc) (user string, newOnClose N.CloseHandlerFunc, loaded bool) {
	checked, isLogin := ctx.Value(loginKey{}).(*login)
	if !isLogin || checked == nil {
		return "", onClose, true
	}
	name, hasUser := auth.UserFromContext[string](ctx)
	list := checked.list.Swap(nil)
	if !hasUser || list == nil {
		return "", onClose, false
	}
	return l.users.Enter(list.numbers[name], conn, onClose)
}

// Update is UpdateLiveUsers of the inbound. Without users an inbound is open to everybody, and of two
// passwords of a name nobody can say which one a connection came with: both need a new inbound.
func (l *Logins) Update(users []auth.User) bool {
	running := l.list.Load()
	if len(users) == 0 || running.authenticator == nil || !running.unique {
		return false
	}
	numbers, apply := l.users.Update(loginUsers(users))
	list := newLoginList(users, numbers)
	if !list.unique {
		return false
	}
	l.list.Store(list)
	apply()
	return true
}

// Count is the number of connections that are open.
func (l *Logins) Count() int { return l.users.Count() }
