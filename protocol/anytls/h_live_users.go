package anytls

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
)

var _ adapter.LiveUsersInbound = (*Inbound)(nil)

func liveUsers(users []option.AnyTLSUser) (names []string, secrets []string) {
	return common.Map(users, func(it option.AnyTLSUser) string { return it.Name }),
		common.Map(users, func(it option.AnyTLSUser) string { return it.Password })
}

func (h *Inbound) hNumberUsers(users []option.AnyTLSUser) (numbers []int) {
	h.hUsers, numbers = inbound.NewUsers(liveUsers(users))
	return
}

// UpdateLiveUsers implements adapter.LiveUsersInbound.
func (h *Inbound) UpdateLiveUsers(options any) (bool, error) {
	users := options.(*option.AnyTLSInboundOptions).Users
	numbers, apply := h.hUsers.Update(liveUsers(users))
	err := h.service.UpdateUsers(numbers, common.Map(users, func(it option.AnyTLSUser) string {
		return it.Password
	}))
	if err != nil {
		return false, err
	}
	apply()
	return true, nil
}
