package tuic

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/gofrs/uuid/v5"
)

var _ adapter.LiveUsersInbound = (*Inbound)(nil)

func liveUsers(users []option.TUICUser) (names []string, secrets []string) {
	return common.Map(users, func(it option.TUICUser) string { return it.Name }),
		common.Map(users, func(it option.TUICUser) string { return it.UUID + " " + it.Password })
}

func (h *Inbound) hNumberUsers(users []option.TUICUser) (numbers []int) {
	h.hUsers, numbers = inbound.NewUsers(liveUsers(users))
	return
}

func liveCredentials(users []option.TUICUser) (uuids [][16]byte, passwords []string, err error) {
	for index, user := range users {
		if user.UUID == "" {
			return nil, nil, E.New("missing uuid for user ", index)
		}
		userUUID, err := uuid.FromString(user.UUID)
		if err != nil {
			return nil, nil, E.Cause(err, "invalid uuid for user ", index)
		}
		uuids = append(uuids, userUUID)
		passwords = append(passwords, user.Password)
	}
	return
}

// UpdateLiveUsers implements adapter.LiveUsersInbound.
func (h *Inbound) UpdateLiveUsers(options any) (bool, error) {
	users := options.(*option.TUICInboundOptions).Users
	uuids, passwords, err := liveCredentials(users)
	if err != nil {
		return false, err
	}
	numbers, apply := h.hUsers.Update(liveUsers(users))
	h.server.UpdateUsers(numbers, uuids, passwords)
	apply()
	return true, nil
}
