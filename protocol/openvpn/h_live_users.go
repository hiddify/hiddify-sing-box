package openvpn

import (
	"context"
	"fmt"
	"io"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	N "github.com/sagernet/sing/common/network"
)

var _ adapter.LiveUsersEndpoint = (*ServerEndpoint)(nil)

func liveUsers(users []option.VPNServerUser) (names []string, secrets []string) {
	return common.Map(users, func(it option.VPNServerUser) string { return it.Username }),
		common.Map(users, func(it option.VPNServerUser) string { return fmt.Sprint(it.Password, "\n", it.Address) })
}

// hSetUsers is for the start; without users the clients are known by their certificates only.
func (s *ServerEndpoint) hSetUsers(users []option.VPNServerUser) {
	if len(users) == 0 {
		return
	}
	s.hUsers, _ = inbound.NewUsers(liveUsers(users))
	authenticator := authenticatorFromUsers(users)
	s.hAuthenticator.Store(&authenticator)
	s.serverOptions.Authentication.Authenticator = func(ctx context.Context, username string, password string) error {
		return (*s.hAuthenticator.Load())(ctx, username, password)
	}
}

// hEnter is Users.Enter for the user of the session with this address.
func (s *ServerEndpoint) hEnter(source netip.Addr, conn io.Closer, onClose N.CloseHandlerFunc) (user string, newOnClose N.CloseHandlerFunc, loaded bool) {
	user = s.server.AuthenticatedUsername(source)
	if s.hUsers == nil {
		return user, onClose, true
	}
	number, loaded := s.hUsers.Number(user)
	if !loaded {
		return "", onClose, false
	}
	return s.hUsers.Enter(number, conn, onClose)
}

func (s *ServerEndpoint) hJudgeFlow(user string, verdict tun.FlowVerdict) tun.FlowVerdict {
	if s.hUsers == nil {
		return verdict
	}
	number, loaded := s.hUsers.Number(user)
	if !loaded {
		return tun.FlowVerdict{Action: tun.ActionDrop}
	}
	return s.hUsers.EnterFlow(number, user, verdict)
}

// LiveUsersField implements adapter.LiveUsersEndpoint.
func (s *ServerEndpoint) LiveUsersField() string { return "users" }

// PrepareLiveUsers implements adapter.LiveUsersEndpoint.
func (s *ServerEndpoint) PrepareLiveUsers(options any) (func() error, error) {
	users := options.(*option.OpenVPNServerEndpointOptions).Users
	if !s.started.Load() || s.hUsers == nil || len(users) == 0 {
		return nil, nil // without users the clients sign in another way
	}
	pools, err := option.BuildVPNAddressPools(users, s.options.Address)
	if err != nil {
		return nil, err
	}
	names, secrets := liveUsers(users)
	if len(common.Uniq(names)) != len(names) {
		return nil, nil // the name is the login, and has one password
	}
	return func() error {
		if err := s.server.SetUserAddressPools(pools); err != nil {
			return err
		}
		stay := make(map[string]bool, len(users))
		for i, name := range names {
			_, stay[name] = s.hUsers.Find(name, secrets[i])
		}
		authenticator := authenticatorFromUsers(users)
		s.hAuthenticator.Store(&authenticator)
		moved := s.server.EndSessions(func(username string) bool { return !stay[username] })
		_, apply := s.hUsers.Update(names, secrets)
		apply()
		for _, username := range moved {
			if number, loaded := s.hUsers.Number(username); loaded {
				s.hUsers.Disconnect(number)
			}
		}
		return nil
	}, nil
}
