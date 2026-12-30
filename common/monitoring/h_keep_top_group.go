package monitoring

import (
	"slices"

	"github.com/sagernet/sing-box/option"
)

// A group of keep top (keep_top.groups) keeps the count fastest of its own lazy outbounds in use,
// beside the count fastest of all: keep top pins them (keepTopPinnedLocked). They are ranked by
// what keep top knows of their pings: the ones that answered, fastest first, then the ones never
// tested, in the config's order, then the ones that timed out. A kept one is tested with the
// cycles, and one at rest when a pick goes through the ones at rest (keep_top.refresh), so a
// faster one takes the place of a slower one, and one that stops answering gives its place to the
// next. Only these join the outbounds in use, not the whole group.

// topGroup is a group of keep top with what does not change from one test to the next: a group can
// be a whole subscription of ten thousand and more, and its best are looked for after every test.
type topGroup struct {
	members []string // the lazy ones keep top manages, each once, in the config's order
	count   int
}

// newTopGroup is group with its members of tags, the outbounds keep top manages in the config's
// order; places is where each of them is in tags.
func newTopGroup(group option.KeepTopGroupOptions, tags []string, places map[string]int) topGroup {
	var at []int
	for _, tag := range group.Outbounds {
		if place, managed := places[tag]; managed {
			at = append(at, place)
		}
	}
	slices.Sort(at)
	at = slices.Compact(at)
	members := make([]string, len(at))
	for i, place := range at {
		members[i] = tags[place]
	}
	return topGroup{members: members, count: max(group.Count, 1)}
}

// best are the outbounds that keep top keeps in use for the group: the count best by their pings.
// It goes through the members once. The result is not to be changed: it may be the members.
func (g topGroup) best(pings map[string]*topPing) []string {
	if len(g.members) <= g.count {
		return g.members
	}
	type ranked struct {
		tag   string
		class int
		delay int32
	}
	best := make([]ranked, 0, g.count+1)
	for _, tag := range g.members {
		member := ranked{tag: tag}
		switch ping := pings[tag]; {
		case ping == nil || ping.Delay == 0:
			member.class = 1
		case pingAlive(ping.Delay):
			member.delay = ping.Delay
		default:
			member.class = 2
		}
		// after the ones as good as it: they are before it in the config
		at := len(best)
		for at > 0 && (member.class < best[at-1].class || member.class == best[at-1].class && member.delay < best[at-1].delay) {
			at--
		}
		if at == g.count {
			continue
		}
		best = slices.Insert(best, at, member)
		best = best[:min(len(best), g.count)]
	}
	tags := make([]string, len(best))
	for i, member := range best {
		tags[i] = member.tag
	}
	return tags
}
