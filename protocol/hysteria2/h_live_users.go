package hysteria2

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
)

var _ adapter.LiveUsersInbound = (*Inbound)(nil)

func liveUsers(users []option.Hysteria2User) (names []string, secrets []string) {
	return common.Map(users, func(it option.Hysteria2User) string { return it.Name }),
		common.Map(users, func(it option.Hysteria2User) string { return it.Password })
}

func (h *Inbound) hNumberUsers(users []option.Hysteria2User) (numbers []int) {
	h.hUsers, numbers = inbound.NewUsers(liveUsers(users))
	return
}

func livePasswords(users []option.Hysteria2User) []string {
	return common.Map(users, func(it option.Hysteria2User) string { return it.Password })
}

// UpdateLiveUsers implements adapter.LiveUsersInbound.
func (h *Inbound) UpdateLiveUsers(options any) (bool, error) {
	users := options.(*option.Hysteria2InboundOptions).Users
	numbers, apply := h.hUsers.Update(liveUsers(users))
	h.service.UpdateUsers(numbers, livePasswords(users))
	apply()
	return true, nil
}
