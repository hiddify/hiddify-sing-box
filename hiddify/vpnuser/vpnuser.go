// Package vpnuser notes the connections in the tunnels of a VPN server by the user who signed in, so that the list of
// users can change while the server runs. The library of the protocol knows a user by name, and which address is whose.
// peeruser does the same for WireGuard, whose peers are known by their addresses.
package vpnuser

import (
	"fmt"
	"io"

	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	N "github.com/sagernet/sing/common/network"
)

// User is a user with all that makes another one of it when it changes: the password, the addresses.
type User struct {
	Name   string
	Secret string
}

func FromOptions(users []option.VPNServerUser) []User {
	return common.Map(users, func(it option.VPNServerUser) User {
		return User{it.Username, fmt.Sprint(it.Password, "\n", it.Address)}
	})
}

// ErrRemoved ends the connections of a user who is not there any more.
var ErrRemoved = inbound.ErrUserRemoved

// Users are the users of a server; nil lets every connection in, and its list cannot change.
type Users struct{ users *inbound.Users }

// New returns nil for a list that cannot change: see CanTake.
func New(users []User) *Users {
	if !manageable(users) {
		return nil
	}
	list, _ := inbound.NewUsers(namesAndSecrets(users))
	return &Users{list}
}

// manageable: without users the clients sign in another way, and a name that is empty or there twice does not say who it is.
func manageable(users []User) bool {
	names, _ := namesAndSecrets(users)
	return len(users) > 0 && !common.Contains(names, "") && len(common.Uniq(names)) == len(names)
}

func namesAndSecrets(users []User) (names []string, secrets []string) {
	return common.Map(users, func(it User) string { return it.Name }), common.Map(users, func(it User) string { return it.Secret })
}

// CanTake says that the running list can become this one.
func (u *Users) CanTake(users []User) bool {
	return u != nil && manageable(users)
}

// IsCurrent says that there is a user with this name and secret.
func (u *Users) IsCurrent(user User) bool {
	_, loaded := u.users.Find(user.Name, user.Secret)
	return loaded
}

// Update takes another list, which CanTake. setServer gives it to the library, and returns the names of those whose
// sessions it ended: their connections end, also when the name stays.
func (u *Users) Update(users []User, setServer func() (ended []string)) {
	_, apply := u.users.Update(namesAndSecrets(users))
	apply() // first: a new user must be known here when his first connection comes
	for _, name := range setServer() {
		if number, loaded := u.users.Number(name); loaded {
			u.users.Disconnect(number)
		}
	}
}

// Enter notes a connection of the user name, to end it when the user goes. It returns the close handler to use from now
// on, or false when the user is not there any more. otherwise says that the tunnel is of a client that did not sign in as
// one of the users, with a certificate for example: it goes on whatever the list is.
func (u *Users) Enter(name string, otherwise bool, conn io.Closer, onClose N.CloseHandlerFunc) (N.CloseHandlerFunc, bool) {
	if u == nil || otherwise {
		return onClose, true
	}
	number, loaded := u.users.Number(name)
	if !loaded {
		return onClose, false
	}
	_, onClose, loaded = u.users.Enter(number, conn, onClose)
	return onClose, loaded
}

// EnterFlow is Enter for a flow, judged with this name.
func (u *Users) EnterFlow(name string, otherwise bool, verdict tun.FlowVerdict) tun.FlowVerdict {
	if u == nil || otherwise {
		return verdict
	}
	number, loaded := u.users.Number(name)
	if !loaded {
		return tun.FlowVerdict{Action: tun.ActionDrop}
	}
	return u.users.EnterFlow(number, name, verdict)
}

// Count is the number of connections that are open.
func (u *Users) Count() int { return u.users.Count() }
