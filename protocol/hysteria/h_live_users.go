package hysteria

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
)

var _ adapter.LiveUsersInbound = (*Inbound)(nil)

func liveUsers(users []option.HysteriaUser) (names []string, secrets []string) {
	return common.Map(users, func(it option.HysteriaUser) string { return it.Name }),
		common.Map(users, func(it option.HysteriaUser) string { return livePassword(it) })
}

func (h *Inbound) hNumberUsers(users []option.HysteriaUser) (numbers []int) {
	h.hUsers, numbers = inbound.NewUsers(liveUsers(users))
	return
}

func livePassword(user option.HysteriaUser) string {
	if user.AuthString != "" {
		return user.AuthString
	}
	return string(user.Auth)
}

func livePasswords(users []option.HysteriaUser) []string { return common.Map(users, livePassword) }

// UpdateLiveUsers implements adapter.LiveUsersInbound.
func (h *Inbound) UpdateLiveUsers(options any) (bool, error) {
	users := options.(*option.HysteriaInboundOptions).Users
	numbers, apply := h.hUsers.Update(liveUsers(users))
	h.service.UpdateUsers(numbers, livePasswords(users))
	apply()
	return true, nil
}
