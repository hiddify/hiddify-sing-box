package vmess

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
)

var _ adapter.LiveUsersInbound = (*Inbound)(nil)

func liveUsers(users []option.VMessUser) (names []string, secrets []string) {
	return common.Map(users, func(it option.VMessUser) string { return it.Name }),
		common.Map(users, func(it option.VMessUser) string { return it.UUID })
}

func (h *Inbound) hNumberUsers(users []option.VMessUser) (numbers []int) {
	h.hUsers, numbers = inbound.NewUsers(liveUsers(users))
	h.hLegacy = common.Any(users, isLegacy)
	return
}

func isLegacy(it option.VMessUser) bool { return it.AlterId > 0 }

// UpdateLiveUsers implements adapter.LiveUsersInbound.
func (h *Inbound) UpdateLiveUsers(options any) (bool, error) {
	users := options.(*option.VMessInboundOptions).Users
	if h.hLegacy || common.Any(users, isLegacy) {
		return false, nil // a user with an alterId has keys that a task of the service renews
	}
	service := *h.service.Load() // a copy: connections that come in now read the users of this one
	numbers, apply := h.hUsers.Update(liveUsers(users))
	err := service.UpdateUsers(numbers, common.Map(users, func(it option.VMessUser) string {
		return it.UUID
	}), make([]int, len(users)))
	if err != nil {
		return false, err
	}
	h.service.Store(&service)
	apply()
	return true, nil
}
