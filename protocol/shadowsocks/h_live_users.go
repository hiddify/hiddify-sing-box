package shadowsocks

import (
	"io"
	"net"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
)

var _ adapter.LiveUsersInbound = (*MultiInbound)(nil)

func liveUsers(users []option.ShadowsocksUser) (names []string, secrets []string) {
	return common.Map(users, func(it option.ShadowsocksUser) string { return it.Name }),
		common.Map(users, func(it option.ShadowsocksUser) string { return it.Password })
}

func numbered(numbers []int, users []option.ShadowsocksUser) []multiUser {
	return common.MapIndexed(users, func(index int, it option.ShadowsocksUser) multiUser {
		return multiUser{index: numbers[index], name: it.Name}
	})
}

func (h *MultiInbound) hNumberUsers(users []option.ShadowsocksUser) []multiUser {
	var numbers []int
	h.hUsers, numbers = inbound.NewUsers(liveUsers(users))
	return numbered(numbers, users)
}

// hEnter is Users.Enter; the users of the ssm-api service, which has its own list, are not counted. What
// ends is the transport: the connection of the library must not be closed while something is written to it,
// and is closed by who uses it.
func (h *MultiInbound) hEnter(user multiUser, conn io.Closer) (leave func(), loaded bool) {
	if h.hUsers == nil {
		return func() {}, true
	}
	if _, isStream := conn.(net.Conn); isStream {
		if wrapper, isWrapper := conn.(common.WithUpstream); isWrapper {
			if transport, isConn := wrapper.Upstream().(net.Conn); isConn {
				conn = transport
			}
		}
	}
	_, onClose, loaded := h.hUsers.Enter(user.index, conn, nil)
	return func() { onClose(nil) }, loaded
}

// UpdateLiveUsers implements adapter.LiveUsersInbound.
func (h *MultiInbound) UpdateLiveUsers(options any) (bool, error) {
	users := options.(*option.ShadowsocksInboundOptions).Users
	if h.hUsers == nil || len(users) == 0 {
		return false, nil // without users it is another kind of inbound
	}
	numbers, apply := h.hUsers.Update(liveUsers(users))
	err := h.service.UpdateUsersWithPasswords(numbered(numbers, users), common.Map(users, func(it option.ShadowsocksUser) string {
		return it.Password
	}))
	if err != nil {
		return false, err
	}
	apply()
	return true, nil
}
