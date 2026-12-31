package ssh

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"

	"golang.org/x/crypto/ssh"
)

var _ adapter.LiveUsersInbound = (*Inbound)(nil)

func liveUsers(users []option.SSHUser) (names []string, secrets []string) {
	return common.Map(users, func(it option.SSHUser) string { return it.User }),
		common.Map(users, func(it option.SSHUser) string { return it.Password + "\n" + it.PublicKey })
}

// hUser is a user and its number, which a connection keeps from its login on.
type hUser struct {
	option.SSHUser
	number int
}

type hUserNumber struct{}

func (u hUser) permissions() *ssh.Permissions {
	return &ssh.Permissions{ExtraData: map[any]any{hUserNumber{}: u.number}}
}

func hNumberOf(conn *ssh.ServerConn) int {
	return conn.Permissions.ExtraData[hUserNumber{}].(int)
}

func hUserMap(numbers []int, users []option.SSHUser) *map[string]hUser {
	list := make(map[string]hUser, len(users))
	for i, user := range users {
		list[user.User] = hUser{user, numbers[i]}
	}
	return &list
}

// UpdateLiveUsers implements adapter.LiveUsersInbound.
func (h *Inbound) UpdateLiveUsers(options any) (bool, error) {
	users := options.(*option.SSHInboundOptions).Users
	numbers, apply := h.hUsers.Update(liveUsers(users))
	h.users.Store(hUserMap(numbers, users))
	apply()
	return true, nil
}
