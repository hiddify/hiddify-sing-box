package mieru

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"

	"github.com/enfein/mieru/v3/pkg/appctl/appctlcommon"
	mierupb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"
)

var _ adapter.LiveUsersInbound = (*Inbound)(nil)

func liveUsers(users []option.MieruUser) (names []string, secrets []string) {
	return common.Map(users, func(it option.MieruUser) string { return it.Name }),
		common.Map(users, func(it option.MieruUser) string { return it.Password })
}

func (h *Inbound) hInitUsers(users []option.MieruUser) {
	h.hUsers, _ = inbound.NewUsersByName(liveUsers(users))
	h.hSecrets = make(map[string]string)
	h.keepsSecrets(users)
}

// keepsSecrets says that no user of a new list had another password since the start, and notes theirs.
// The library asks for a password once per connection, and a client opens new sessions on it later:
// one who logged in with the old password would come in as the user with the new one.
func (h *Inbound) keepsSecrets(users []option.MieruUser) bool {
	for _, user := range users {
		if secret, known := h.hSecrets[user.Name]; known && secret != user.Password {
			return false
		}
	}
	for _, user := range users {
		h.hSecrets[user.Name] = user.Password
	}
	return true
}

func (s *hServer) setUsers(users []option.MieruUser) {
	s.access.Lock()
	defer s.access.Unlock()
	s.config.Config.Users = common.Map(users, func(it option.MieruUser) *mierupb.User {
		return &mierupb.User{Name: proto.String(it.Name), Password: proto.String(it.Password)}
	})
	if s.mux != nil {
		s.mux.SetServerUsers(appctlcommon.UserListToMap(s.config.Config.Users))
	}
}

// UpdateLiveUsers implements adapter.LiveUsersInbound.
func (h *Inbound) UpdateLiveUsers(options any) (bool, error) {
	users := options.(*option.MieruInboundOptions).Users
	server, isOurs := h.server.(*hServer)
	if !isOurs || len(users) == 0 || !h.keepsSecrets(users) {
		return false, nil
	}
	_, apply := h.hUsers.Update(liveUsers(users))
	apply() // first: the library knows a user by name, so a new one must be here when a session comes
	server.setUsers(users)
	return true, nil
}
