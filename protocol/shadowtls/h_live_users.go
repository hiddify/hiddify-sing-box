package shadowtls

import (
	"context"
	"net"
	"strconv"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	N "github.com/sagernet/sing/common/network"

	shadowtls "github.com/sagernet/sing-shadowtls"
)

var _ adapter.LiveUsersInbound = (*Inbound)(nil)

func liveUsers(users []option.ShadowTLSUser) (names []string, secrets []string) {
	return common.Map(users, func(it option.ShadowTLSUser) string { return it.Name }),
		common.Map(users, func(it option.ShadowTLSUser) string { return it.Password })
}

// numbered gives the library the number of a user as the name, the only thing it says about a user:
// users can have the same name, or none.
func numbered(numbers []int, users []option.ShadowTLSUser) []shadowtls.User {
	return common.MapIndexed(users, func(index int, it option.ShadowTLSUser) shadowtls.User {
		return shadowtls.User{Name: strconv.Itoa(numbers[index]), Password: it.Password}
	})
}

func (h *Inbound) hNumberUsers(users []option.ShadowTLSUser) []shadowtls.User {
	var numbers []int
	h.hUsers, numbers = inbound.NewUsers(liveUsers(users))
	return numbered(numbers, users)
}

// hEnter is Users.Enter; versions 1 and 2 have no users.
func (h *inboundHandler) hEnter(ctx context.Context, conn net.Conn, onClose N.CloseHandlerFunc) (string, N.CloseHandlerFunc, bool) {
	name, hasUser := auth.UserFromContext[string](ctx)
	if !hasUser {
		return "", onClose, true
	}
	number, err := strconv.Atoi(name)
	if err != nil {
		return "", onClose, false
	}
	return h.hUsers.Enter(number, conn, onClose)
}

// UpdateLiveUsers implements adapter.LiveUsersInbound.
func (h *Inbound) UpdateLiveUsers(options any) (bool, error) {
	users := options.(*option.ShadowTLSInboundOptions).Users
	numbers, apply := h.hUsers.Update(liveUsers(users))
	config := h.hConfig
	config.Users = numbered(numbers, users)
	service, err := shadowtls.NewService(config)
	if err != nil {
		return false, err
	}
	h.service.Store(service)
	apply()
	return true, nil
}
