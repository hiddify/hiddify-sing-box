package sstp

import (
	"io"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/hiddify/vpnuser"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-sstp"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var _ adapter.LiveUsersEndpoint = (*ServerEndpoint)(nil)

// hEnter notes a connection that comes out of the tunnel of a server, see vpnuser.Users.Enter.
func (e *endpointBase) hEnter(source M.Socksaddr, conn io.Closer, onClose N.CloseHandlerFunc) (N.CloseHandlerFunc, bool) {
	s, isServer := e.handler.(*ServerEndpoint)
	if !isServer {
		return onClose, true
	}
	user, otherwise := s.server.Account(source.Addr)
	return s.hUsers.Enter(user, otherwise, conn, onClose)
}

func (e *endpointBase) hEnterFlow(source netip.AddrPort, verdict tun.FlowVerdict) tun.FlowVerdict {
	s, isServer := e.handler.(*ServerEndpoint)
	if !isServer {
		return verdict
	}
	user, otherwise := s.server.Account(source.Addr())
	return s.hUsers.EnterFlow(user, otherwise, verdict)
}

// LiveUsersField implements adapter.LiveUsersEndpoint.
func (s *ServerEndpoint) LiveUsersField() string { return "users" }

// PrepareLiveUsers implements adapter.LiveUsersEndpoint.
func (s *ServerEndpoint) PrepareLiveUsers(options any) (func() error, error) {
	users := options.(*option.SSTPServerEndpointOptions).Users
	list := vpnuser.FromOptions(users)
	if !s.hStarted.Load() || !s.hUsers.CanTake(list) {
		return nil, nil
	}
	pools, err := option.BuildVPNAddressPools(users, s.hAddress)
	if err != nil {
		return nil, err
	}
	apply, err := s.server.PrepareUsers(common.Map(users, func(it option.VPNServerUser) sstp.User {
		return sstp.User{Username: it.Username, Password: it.Password}
	}), pools)
	if err != nil {
		return nil, err
	}
	return func() error {
		s.hUsers.Update(list, apply)
		return nil
	}, nil
}
