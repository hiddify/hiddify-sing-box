package masque

import (
	"context"
	stdTLS "crypto/tls"
	"fmt"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/hiddify/vpnuser"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
)

var _ adapter.LiveUsersEndpoint = (*ServerEndpoint)(nil)

// loginList is the users as a request is checked with them.
type loginList struct {
	authenticator *auth.Authenticator // nil when nobody has a password
	keys          serverKeys
	secrets       map[string]string // all that makes another user of one when it changes, by name
	names         []string
}

func newLoginList(users []option.MASQUEServerUser, keys serverKeys) *loginList {
	list := &loginList{
		authenticator: auth.NewAuthenticator(common.Map(passwordUsers(users), func(it option.MASQUEServerUser) auth.User {
			return auth.User{Username: it.Username, Password: it.Password}
		})),
		keys:    keys,
		secrets: make(map[string]string, len(users)),
	}
	for _, user := range users {
		list.names = append(list.names, user.Username)
		list.secrets[user.Username] = fmt.Sprint(user.Password, "\n", user.PublicKey, "\n", user.Address, "\n", user.AllowedRoutes)
	}
	return list
}

func (l *loginList) users() []vpnuser.User {
	return common.Map(l.names, func(name string) vpnuser.User { return vpnuser.User{Name: name, Secret: l.secrets[name]} })
}

type loginKey struct{}

// login holds the list until the tunnel of its request comes: the context lives as long as the tunnel, and with it every
// list there was would stay in memory.
type login struct{ list atomic.Pointer[loginList] }

func (s *ServerEndpoint) hAuthenticate(ctx context.Context) (context.Context, *auth.Authenticator) {
	checked, list := new(login), s.hLogins.Load()
	checked.list.Store(list)
	return context.WithValue(ctx, loginKey{}, checked), list.authenticator
}

func keyUser(ctx context.Context, state *stdTLS.ConnectionState) (string, bool) {
	return ctx.Value(loginKey{}).(*login).list.Load().keys.user(state)
}

// usedSecret is what user signed in with for the request of ctx.
func usedSecret(ctx context.Context, user string) string {
	return ctx.Value(loginKey{}).(*login).list.Swap(nil).secrets[user]
}

// LiveUsersField implements adapter.LiveUsersEndpoint.
func (s *ServerEndpoint) LiveUsersField() string { return "users" }

// PrepareLiveUsers implements adapter.LiveUsersEndpoint.
func (s *ServerEndpoint) PrepareLiveUsers(options any) (func() error, error) {
	next := *options.(*option.MASQUEServerEndpointOptions)
	keys, err := prepareServerKeys(&next) // names the users without a name
	if err != nil {
		return nil, err
	}
	logins := newLoginList(next.Users, keys)
	if !s.started.Load() || !s.hUsers.CanTake(logins.users()) {
		return nil, nil
	}
	if len(keys) > 0 && !s.hTakesKeys {
		return nil, nil // it does not ask its clients for a certificate
	}
	pools, err := option.BuildVPNAddressPools(vpnUsers(next.Users), s.localAddresses)
	if err != nil {
		return nil, err
	}
	routes, err := buildAllowedRoutes(next.Users, s.localAddresses)
	if err != nil {
		return nil, err
	}
	apply, err := s.server.PrepareUsers(pools, routes, logins.secrets)
	if err != nil {
		return nil, err
	}
	return func() error {
		s.hUsers.Update(logins.users(), func() []string {
			s.hLogins.Store(logins)
			return apply()
		})
		return nil
	}, nil
}

func vpnUsers(users []option.MASQUEServerUser) []option.VPNServerUser {
	return common.Map(users, func(it option.MASQUEServerUser) option.VPNServerUser { return it.VPNServerUser })
}
