package naive

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
)

var _ adapter.LiveUsersInbound = (*Inbound)(nil)

func liveUsers(users []auth.User) (names []string, secrets []string) {
	return common.Map(users, func(it auth.User) string { return it.Username }),
		common.Map(users, func(it auth.User) string { return it.Password })
}

func (n *Inbound) hNumberUsers(users []auth.User) {
	n.hUsers, _ = inbound.NewUsersByName(liveUsers(users))
}

// UpdateLiveUsers implements adapter.LiveUsersInbound.
func (n *Inbound) UpdateLiveUsers(options any) (bool, error) {
	users := options.(*option.NaiveInboundOptions).Users
	if len(users) == 0 {
		return false, nil
	}
	_, apply := n.hUsers.Update(liveUsers(users))
	apply()
	return true, nil
}
