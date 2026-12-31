package http

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
)

var _ adapter.LiveUsersInbound = (*Inbound)(nil)

// UpdateLiveUsers implements adapter.LiveUsersInbound.
func (h *Inbound) UpdateLiveUsers(options any) (bool, error) {
	return h.hUsers.Update(options.(*option.HTTPInboundOptions).Users), nil
}
