package monitoring

import (
	"slices"

	"github.com/sagernet/sing-box/option"
)

// keep_top.separate: lazy outbounds with a keep top of their own, each a keepTopState beside the
// main one. The main keep top does not see them, neither to choose nor to count, and they do not
// see its options: a count, a ping limit or countries meant for one subscription do not leave out
// the proxies of another one in the same config. Every state picks, refills and rests by itself;
// the lazy outbounds in use are those of all of them (setActive).

// separateState is a separate keep top with what it is to do now.
type separateState struct {
	state   *keepTopState
	options *option.KeepTopOptions
	only    map[string]struct{}
}

// keepTops are the states of keep top: the main one, then the separate ones.
func (m *OutboundMonitoring) keepTops() []*keepTopState {
	states := []*keepTopState{&m.keepTop}
	if separate := m.keepTopSeparate.Load(); separate != nil {
		states = append(states, *separate...)
	}
	return states
}

// keepTopSeparateFor makes the separate states of options, going on with the ones there are, in
// their order, and closes those with no place in it. The options are the caller's to set.
func (m *OutboundMonitoring) keepTopSeparateFor(options *option.KeepTopOptions) []separateState {
	old := m.keepTops()[1:]
	var states []*keepTopState
	var sets []separateState
	if options != nil {
		taken := make(map[string]struct{})
		for i, separate := range options.Separate {
			only := make(map[string]struct{}, len(separate.Outbounds))
			for _, tag := range separate.Outbounds {
				if _, is := taken[tag]; !is {
					taken[tag] = struct{}{}
					only[tag] = struct{}{}
				}
			}
			state := &keepTopState{}
			if i < len(old) {
				state = old[i]
			} else {
				// the ones in use stay so until its first step, which comes after the main one's
				state.using = m.inUse(only)
			}
			states = append(states, state)
			sets = append(sets, separateState{state: state, options: separateOptions(options, separate), only: only})
		}
	}
	m.keepTopSeparate.Store(&states)
	for _, state := range old[min(len(states), len(old)):] {
		state.close()
	}
	return sets
}

// inUse are the outbounds of tags that do not rest.
func (m *OutboundMonitoring) inUse(tags map[string]struct{}) []string {
	var used []string
	for tag := range tags {
		if state := m.getState(tag); state != nil && !m.parked(tag, state) {
			used = append(used, tag)
		}
	}
	slices.Sort(used)
	return used
}

// separateOptions are the options of a separate keep top of options.
func separateOptions(options *option.KeepTopOptions, separate option.KeepTopSeparateOptions) *option.KeepTopOptions {
	own := *options // batch, pinned, helpers, refresh
	own.Groups, own.Separate = nil, nil
	own.Count, own.Answering = separate.Count, separate.Answering
	own.Countries, own.SameCountry, own.MaxDelay = separate.Countries, separate.SameCountry, separate.MaxDelay
	own.Quick, own.FirstFound, own.FirstFoundCount = separate.Quick, separate.FirstFound, separate.FirstFoundCount
	return &own
}

// separateTags are the outbounds of the separate keep tops of options.
func separateTags(options *option.KeepTopOptions) map[string]struct{} {
	tags := make(map[string]struct{})
	if options != nil {
		for _, separate := range options.Separate {
			for _, tag := range separate.Outbounds {
				tags[tag] = struct{}{}
			}
		}
	}
	return tags
}
