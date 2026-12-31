package trojan

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
)

var _ adapter.LiveUsersInbound = (*Inbound)(nil)

func liveUsers(users []option.TrojanUser) (names []string, secrets []string) {
	return common.Map(users, func(it option.TrojanUser) string { return it.Name }),
		common.Map(users, func(it option.TrojanUser) string { return it.Password })
}

func (h *Inbound) hNumberUsers(users []option.TrojanUser) (numbers []int) {
	h.hUsers, numbers = inbound.NewUsers(liveUsers(users))
	return
}

// UpdateLiveUsers implements adapter.LiveUsersInbound.
func (h *Inbound) UpdateLiveUsers(options any) (bool, error) {
	users := options.(*option.TrojanInboundOptions).Users
	service := *h.service.Load() // a copy: connections that come in now read the users of this one
	numbers, apply := h.hUsers.Update(liveUsers(users))
	err := service.UpdateUsers(numbers, common.Map(users, func(it option.TrojanUser) string {
		return it.Password
	}))
	if err != nil {
		return false, err
	}
	h.service.Store(&service)
	apply()
	return true, nil
}
