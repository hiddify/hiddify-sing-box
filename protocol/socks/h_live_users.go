package socks

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
)

var _ adapter.LiveUsersInbound = (*Inbound)(nil)

// UpdateLiveUsers implements adapter.LiveUsersInbound.
func (h *Inbound) UpdateLiveUsers(options any) (bool, error) {
	return h.authenticator.Update(options.(*option.SocksInboundOptions).Users), nil
}
