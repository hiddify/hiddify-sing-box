package vless

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
)

var _ adapter.LiveUsersInbound = (*Inbound)(nil)

func liveUsers(users []option.VLESSUser) (names []string, secrets []string) {
	return common.Map(users, func(it option.VLESSUser) string { return it.Name }),
		common.Map(users, func(it option.VLESSUser) string { return it.UUID + " " + it.Flow })
}

func (h *Inbound) hNumberUsers(users []option.VLESSUser) (numbers []int) {
	h.hUsers, numbers = inbound.NewUsers(liveUsers(users))
	return
}

// hSetUsers changes a copy of the service: connections that come in now read the users of this one.
func (h *Inbound) hSetUsers(numbers []int, users []option.VLESSUser) {
	service := *h.service.Load()
	service.UpdateUsers(numbers, common.Map(users, func(it option.VLESSUser) string {
		return it.UUID
	}), common.Map(users, func(it option.VLESSUser) string {
		return it.Flow
	}))
	h.service.Store(&service)
}

// UpdateLiveUsers implements adapter.LiveUsersInbound.
func (h *Inbound) UpdateLiveUsers(options any) (bool, error) {
	users := options.(*option.VLESSInboundOptions).Users
	if _, kernelTLS := h.tlsConfig.(*tls.KTlSServerConfig); kernelTLS && common.Any(users, func(it option.VLESSUser) bool {
		return it.Flow != ""
	}) {
		return false, nil // chosen at the start, for users without a flow
	}
	numbers, apply := h.hUsers.Update(liveUsers(users))
	h.hSetUsers(numbers, users)
	apply()
	return true, nil
}
