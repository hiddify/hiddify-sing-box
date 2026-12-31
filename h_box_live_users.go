package box

import (
	"context"
	"slices"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
)

// updateLiveUsers gives a new list of users to every inbound that differs in nothing else and can
// take it, and moves its tag from Inbounds.Replaced to Users.
func (s *Box) updateLiveUsers(plan *hotReloadPlan) error {
	var replaced []string
	for _, tag := range plan.result.Inbounds.Replaced {
		updated, err := s.updateUsersOf(plan.inbounds.oldItems[tag], plan.inbounds.newItems[tag])
		if err != nil {
			return E.Cause(err, "hot reload: users of inbound ", tag)
		}
		if updated {
			plan.result.Users = append(plan.result.Users, tag)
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
	same, err := sameButUsers(s.ctx, oldItem.options, newItem.options)
	if err != nil || !same {
		return false, err
	}
	return inbound.UpdateLiveUsers(newItem.options)
}

func sameButUsers(ctx context.Context, oldOptions any, newOptions any) (bool, error) {
	keys, err := changedKeys(ctx, oldOptions, newOptions)
	return slices.Equal(keys, []string{"users"}), err
}
