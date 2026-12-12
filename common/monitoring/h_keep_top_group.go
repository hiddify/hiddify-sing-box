package monitoring

import (
	"slices"
	"sort"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
)

// A group of keep top (keep_top.groups) keeps the count fastest of its own lazy outbounds in use,
// beside the count fastest of all: keep top pins them (keepTopPinnedLocked). They are ranked by
// what keep top knows of their pings: the ones that answered, fastest first, then the ones never
// tested, in the config's order, then the ones that timed out. A kept one is tested with the
// cycles, and one at rest when a pick goes through the ones at rest (keep_top.refresh), so a
// faster one takes the place of a slower one, and one that stops answering gives its place to the
// next. Only these join the outbounds in use, not the whole group.

// groupBest are the outbounds of group that keep top keeps in use for it: of the lazy ones it
// manages (owners), the count best by their pings; order is the config's order of the lazy ones.
func groupBest(group option.KeepTopGroupOptions, order []string, owners map[string]adapter.Outbound, pings map[string]*topPing) []string {
	count := group.Count
	if count <= 0 {
		count = 1
	}
	var members []string
	for _, tag := range group.Outbounds {
		if _, managed := owners[tag]; managed && !slices.Contains(members, tag) {
			members = append(members, tag)
		}
	}
	if len(members) <= count {
		return members
	}
	rank := func(tag string) (int, int32) {
		ping := pings[tag]
		switch {
		case ping == nil || ping.Delay == 0:
			return 1, 0
		case pingAlive(ping.Delay):
			return 0, ping.Delay
		default:
			return 2, 0
		}
	}
	position := func(tag string) int { return slices.Index(order, tag) }
	sort.SliceStable(members, func(i, j int) bool {
		ci, di := rank(members[i])
		cj, dj := rank(members[j])
		if ci != cj {
			return ci < cj
		}
		if di != dj {
			return di < dj
		}
		return position(members[i]) < position(members[j])
	})
	return members[:count]
}
