package box

import (
	"context"
	"slices"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
)

// prepareLiveUsers returns what gives a running endpoint its new list of users, or nil when more than
// that changed or the endpoint cannot take it.
func (s *Box) prepareLiveUsers(oldItem *hotReloadItem, newItem *hotReloadItem) (func() error, error) {
	if oldItem.typ != newItem.typ {
		return nil, nil
	}
	running, loaded := s.outbound.Outbound(newItem.tag)
	if !loaded {
		return nil, nil
	}
	endpoint, isLive := running.(adapter.LiveUsersEndpoint)
	if !isLive {
		return nil, nil
	}
	same, err := sameBut(s.ctx, oldItem.options, newItem.options, endpoint.LiveUsersField())
	if err != nil || !same {
		return nil, err
	}
	return endpoint.PrepareLiveUsers(newItem.options)
}

// updateLiveUsers gives the new lists of users to the endpoints of the plan, and to every inbound that
// differs in nothing else and can take it, whose tag moves from Inbounds.Replaced to Users.
func (s *Box) updateLiveUsers(plan *hotReloadPlan) error {
	for _, update := range plan.updateUsers {
		if err := update(); err != nil {
			return E.Cause(err, "hot reload: users of an endpoint")
		}
		plan.touched = true
	}
	var replaced []string
	plan.liveInbounds = make(map[string]bool)
	for _, tag := range plan.result.Inbounds.Replaced {
		updated, err := s.updateUsersOf(plan.inbounds.oldItems[tag], plan.inbounds.newItems[tag])
		if err != nil {
			return E.Cause(err, "hot reload: users of inbound ", tag)
		}
		if updated {
			plan.result.Users = append(plan.result.Users, tag)
			plan.liveInbounds[tag] = true
			plan.touched = true
		} else {
			replaced = append(replaced, tag)
		}
	}
	plan.result.Inbounds.Replaced = replaced
	return nil
}

func (s *Box) updateUsersOf(oldItem *hotReloadItem, newItem *hotReloadItem) (bool, error) {
	if oldItem.typ != newItem.typ {
		return false, nil
	}
	running, loaded := s.inbound.Get(newItem.tag)
	if !loaded {
		return false, nil
	}
	inbound, isLive := running.(adapter.LiveUsersInbound)
	if !isLive {
		return false, nil
	}
	same, err := sameBut(s.ctx, oldItem.options, newItem.options, "users")
	if err != nil || !same {
		return false, err
	}
	return inbound.UpdateLiveUsers(newItem.options)
}

func sameBut(ctx context.Context, oldOptions any, newOptions any, field string) (bool, error) {
	keys, err := changedKeys(ctx, oldOptions, newOptions)
	return slices.Equal(keys, []string{field}), err
}
