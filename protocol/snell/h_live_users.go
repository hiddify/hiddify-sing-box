package snell

import (
	"context"
	"io"
	"net"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/option"
	snellprotocol "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing-snell/snellv5"
	"github.com/sagernet/sing-snell/snellv6"
	"github.com/sagernet/sing/common"
	N "github.com/sagernet/sing/common/network"
)

var _ adapter.LiveUsersInbound = (*Inbound)(nil)

func liveUsers(users []option.SnellUser) (names []string, secrets []string) {
	return common.Map(users, func(it option.SnellUser) string { return it.Name }),
		common.Map(users, func(it option.SnellUser) string { return it.UserKey })
}

func (h *Inbound) hNumberUsers(users []option.SnellUser) (numbers []int) {
	h.hUsers, numbers = inbound.NewUsers(liveUsers(users))
	return
}

// hService is the service for a connection that comes in now.
func (h *Inbound) hService() snellprotocol.Service {
	if service := h.hNext.Load(); service != nil {
		return *service
	}
	return h.service
}

type hTransport struct{}

// hWithTransport keeps the connection under those of the protocol for hEnter.
func hWithTransport(ctx context.Context, conn net.Conn) context.Context {
	return context.WithValue(ctx, hTransport{}, conn)
}

// hEnter is Users.Enter. A connection of the protocol ends in one direction only when it is closed, so
// that its transport can be used again, and what the user sends would go on: the transport ends with it.
func (h *Inbound) hEnter(ctx context.Context, number int, conn io.Closer, onClose N.CloseHandlerFunc) (string, N.CloseHandlerFunc, bool) {
	if transport, isKept := ctx.Value(hTransport{}).(net.Conn); isKept {
		conn = transport
	}
	return h.hUsers.Enter(number, conn, onClose)
}

// UpdateLiveUsers implements adapter.LiveUsersInbound.
func (h *Inbound) UpdateLiveUsers(options any) (bool, error) {
	users := options.(*option.SnellInboundOptions).Users
	if len(h.users) == 0 || len(users) == 0 {
		return false, nil // without users it is another service
	}
	numbers, apply := h.hUsers.Update(liveUsers(users))
	keys := common.Map(users, func(it option.SnellUser) []byte { return []byte(it.UserKey) })
	var (
		service snellprotocol.Service
		err     error
	)
	// a copy, which shares the memory of used salts: connections that come in now read the users of this one
	switch running := h.hService().(type) {
	case *snellv5.MultiService[int]:
		next := *running
		service, err = &next, next.UpdateUsers(numbers, keys)
	case *snellv6.MultiService[int]:
		next := *running
		service, err = &next, next.UpdateUsers(numbers, keys)
	}
	if err != nil {
		return false, err
	}
	h.hNext.Store(&service)
	apply()
	return true, nil
}
