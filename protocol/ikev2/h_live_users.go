package ikev2

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/hiddify/vpnuser"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-ikev2"
	"github.com/sagernet/sing/common"
)

var _ adapter.LiveUsersEndpoint = (*ServerEndpoint)(nil)

// LiveUsersField implements adapter.LiveUsersEndpoint.
func (s *ServerEndpoint) LiveUsersField() string { return "users" }

// PrepareLiveUsers implements adapter.LiveUsersEndpoint.
func (s *ServerEndpoint) PrepareLiveUsers(options any) (func() error, error) {
	users := options.(*option.IKEv2ServerEndpointOptions).Users
	list := vpnuser.FromOptions(users)
	if !s.started.Load() || !s.hUsers.CanTake(list) {
		return nil, nil
	}
	pools, err := option.BuildVPNAddressPools(users, s.options.Address)
	if err != nil {
		return nil, err
	}
	apply, err := s.server.PrepareUsers(common.Map(users, func(it option.VPNServerUser) ikev2.User {
		return ikev2.User{Username: it.Username, Password: it.Password}
	}), pools)
	if err != nil {
		return nil, err
	}
	return func() error {
		s.hUsers.Update(list, apply)
		return nil
	}, nil
}
