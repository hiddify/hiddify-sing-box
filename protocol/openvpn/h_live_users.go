package openvpn

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/hiddify/vpnuser"
	"github.com/sagernet/sing-box/option"
)

var _ adapter.LiveUsersEndpoint = (*ServerEndpoint)(nil)

// hSetUsers is for the start; without users the clients are known by their certificates only.
func (s *ServerEndpoint) hSetUsers(users []option.VPNServerUser) {
	if len(users) == 0 {
		return
	}
	s.hUsers = vpnuser.New(vpnuser.FromOptions(users))
	authenticator := authenticatorFromUsers(users)
	s.hAuthenticator.Store(&authenticator)
	s.serverOptions.Authentication.Authenticator = func(ctx context.Context, username string, password string) error {
		return (*s.hAuthenticator.Load())(ctx, username, password)
	}
}

// LiveUsersField implements adapter.LiveUsersEndpoint.
func (s *ServerEndpoint) LiveUsersField() string { return "users" }

// PrepareLiveUsers implements adapter.LiveUsersEndpoint.
func (s *ServerEndpoint) PrepareLiveUsers(options any) (func() error, error) {
	users := options.(*option.OpenVPNServerEndpointOptions).Users
	list := vpnuser.FromOptions(users)
	if !s.started.Load() || !s.hUsers.CanTake(list) {
		return nil, nil
	}
	pools, err := option.BuildVPNAddressPools(users, s.options.Address)
	if err != nil {
		return nil, err
	}
	return func() error {
		if err := s.server.SetUserAddressPools(pools); err != nil {
			return err
		}
		stay := make(map[string]bool, len(users))
		for _, user := range list {
			stay[user.Name] = s.hUsers.IsCurrent(user)
		}
		s.hUsers.Update(list, func() []string {
			authenticator := authenticatorFromUsers(users)
			s.hAuthenticator.Store(&authenticator)
			ended := s.server.EndSessions(func(username string) bool { return !stay[username] })
			for name, stays := range stay {
				if !stays {
					ended = append(ended, name)
				}
			}
			return ended
		})
		return nil
	}, nil
}
