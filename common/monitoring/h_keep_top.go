package monitoring

import (
	"fmt"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
)

// Keep top (experimental.monitoring.keep_top): of the lazy outbounds, the monitoring uses only
// the fastest few, and the one a selector has selected. The others rest (h_parked.go): they are
// not tested, no group sees them, and so they are never created. Nothing in the config changes
// while it picks, so nothing is reloaded and no connection is cut: an outbound that goes to rest
// is closed when its connections end.
//
// It does not test them all to find the fastest: it goes through them a few at a time, a stage
// (h_keep_top_plan.go). A stage uses the best found so far and the next batch still to test, in
// the order the cycles test in: by their last ping, fastest first, the ones never tested between
// them, the ones that failed last. As each ping comes in, the one that does not answer, or is too
// slow for the top, goes back to rest, and the next one takes its place in the batch: a proxy
// that takes its whole timeout holds its own place, not the others'. With quick the pick ends once
// the ones left were slower the last time, else when all were tested. A hot reload keeps the pick
// while the kept outbounds are still there, unchanged, and one of them answers; otherwise, and
// when every kept outbound has timed out, a new pick goes through them again.
//
// Outbounds that are not lazy are not its business: they run and are tested as without it.

// topOrder is what a step of keep top is for, beside going on with the pick.
type topOrder struct {
	restart bool     // a new pick: every kept outbound timed out, or one of them was replaced
	keep    []string // the kept outbounds to go on with; nil for all
	// asIs: the kept outbounds stay whatever their pings say; only the pinned ones join them
	asIs bool
	// fill: the new pick only fills the places that are free, and ends once they are
	fill bool
	// add: outbounds at rest that answered a test just now, to keep beside the kept ones
	add []string
	// refresh: the new pick looks again at the ones at rest whose results are old (topPing.hint)
	refresh bool
}

// keepTopState is what keep top does: nothing (no options, or nothing to leave out), a pick
// under way, or the outbounds kept.
type keepTopState struct {
	access  sync.Mutex
	options *option.KeepTopOptions // nil: off
	// only are the outbounds of a separate state (h_keep_top_separate.go), nil for the main one,
	// which has all but those
	only map[string]struct{}
	// using are the outbounds it uses, as it last told setActive; guarded by parkAccess, not access
	using []string
	// the lazy outbounds, in the config's order, and the instance each one's ping is of
	tags   []string
	owners map[string]adapter.Outbound
	pings  map[string]*topPing
	groups []topGroup // keep_top.groups, of these outbounds (keepTopRefreshLocked)
	// on: there is something to leave out. Then: the count and places of the last step,
	on     bool
	count  int
	places topPlaces
	kept   map[string]struct{} // nil until the pick is over
	// guests are the kept ones that the pick did not choose: they are used because they are
	// pinned, or selected, and only as long as they are
	guests  map[string]struct{}
	picking bool                 // a pick is under way: loaded is a stage of it
	pick    uint64               // the pick: a ping of it is not tested again in it
	pickSeq uint64               // the last pick given a number
	round   int                  // how many times in a row all were gone through with no answer
	hold    time.Time            // with round above 0: the next stage waits until then, or an answer
	loaded  []string             // the outbounds in use: the others rest
	batch   []string             // the ones of loaded the stage tests
	window  int                  // how many the stage may test: batch, and more while none answers (h_silent.go)
	batchAt map[string]time.Time // when each of batch came into it
	closed  atomic.Bool          // the monitoring is: no step and no timer any more; set before access is taken
	timer   *time.Timer          // the deadline of a test of the batch, the end of the hold, or recheckAt
	// After the pick, while fewer are kept than may be and others rest (h_keep_top_refill.go):
	fill      bool      // the pick under way only fills the free places
	had       int       // how many of the kept answered when that pick began
	rechecks  int       // how many times in a row the ones at rest were gone through for nothing
	recheckAt time.Time // when they are gone through again
	// searching are the ones at rest that register or search before they work (WARP), used while
	// there is a place for them (h_keep_top_search.go): the zero time while they search, else when
	// they were through
	searching map[string]time.Time
	saved     time.Time // when a step last saved the pings (keepTopSaveEvery)
	// refreshAt is when, with every place taken, a pick goes through the ones at rest again
	// (keep_top.refresh, h_keep_top_refill.go); zero when it does not
	refreshAt  time.Time
	refreshing bool // the pick under way is a refresh: its retry is keep_top.refresh
	// what KeepTopSearching and KeepTopPicking answer (tellLocked), without access: a step holds it
	// for as long as it takes, and the core asks while it stops
	isSearching, isPicking atomic.Bool
	timerWaits             atomic.Bool // a look of the timer waits for access (keepTopTimed)
}

// tellLocked is called once a step has settled what it does, before it tells the groups.
func (k *keepTopState) tellLocked() {
	k.isPicking.Store(k.on && k.picking)
	k.isSearching.Store(k.on && k.picking && k.round == 0)
}

// keepTopSaveEvery is how often the steps of a pick save the pings they got so far.
const keepTopSaveEvery = 5 * time.Second

// saveEvery is keepTopSaveEvery, and more for a long list: a save writes all of it, which for 2,255 outbounds
// takes some megabytes for a moment, of the 50 that iOS gives a VPN (hiddify-app#3198).
func saveEvery(outbounds int) time.Duration {
	return max(keepTopSaveEvery, time.Duration(outbounds)*10*time.Millisecond)
}

// KeepTopSearching reports a first pick still going through the outbounds: the ones in use all
// failing does not mean that none works, while there are others to test.
func (m *OutboundMonitoring) KeepTopSearching() bool {
	return slices.ContainsFunc(m.keepTops(), func(k *keepTopState) bool { return k.isSearching.Load() })
}

// KeepTopPicking reports a pick under way, the first or a later one: which outbounds stay in use
// is not settled yet.
func (m *OutboundMonitoring) KeepTopPicking() bool {
	return slices.ContainsFunc(m.keepTops(), func(k *keepTopState) bool { return k.isPicking.Load() })
}

// SetKeepTop changes the keep top options of a running monitoring (hot reload); nil turns it off.
func (m *OutboundMonitoring) SetKeepTop(options *option.KeepTopOptions) {
	separate := m.keepTopSeparateFor(options)
	m.keepTopSet(&m.keepTop, options, nil)
	for _, set := range separate {
		m.keepTopSet(set.state, set.options, set.only)
	}
}

// keepTopSet gives k its new options, and the outbounds it has when it is a separate one (only).
func (m *OutboundMonitoring) keepTopSet(k *keepTopState, options *option.KeepTopOptions, only map[string]struct{}) {
	k.access.Lock()
	defer k.access.Unlock()
	// the pings kept are of the old max_delay: taken again from the tests, by the new one
	if options != nil && k.options != nil && options.MaxDelay != k.options.MaxDelay {
		clear(k.owners)
	}
	// one that is no helper any more may be faster than the kept ones
	freed := false
	var joined map[string]struct{} // the ones that were of a separate keep top, and are no more
	if options != nil && k.options != nil {
		joined = separateTags(k.options)
		for tag := range separateTags(options) {
			delete(joined, tag)
		}
		helpers := tagSet(options.Helpers)
		freed = slices.ContainsFunc(k.options.Helpers, func(tag string) bool {
			_, still := helpers[tag]
			return !still
		})
	}
	k.options, k.only = options, only
	m.parkLazy.Store(options != nil)
	if options == nil {
		m.keepTopStopLocked(k)
		if m.started {
			m.emitAllGroupEvents(m.reg())
		}
		return
	}
	changed, _ := m.keepTopRefreshLocked(k, m.reg())
	for tag := range joined {
		if _, managed := k.owners[tag]; managed {
			freed = true
			break
		}
	}
	if freed && !changed && k.on && !k.picking && k.kept != nil {
		m.keepTopStepLocked(k, topOrder{restart: true, refresh: true})
		return
	}
	m.keepTopStepLocked(k, topOrder{restart: changed})
}

// keepTopStart is the first step, before the first cycle, which then tests the first stage.
func (m *OutboundMonitoring) keepTopStart() {
	for _, set := range m.keepTopSeparateFor(m.keepTop.options) {
		set.state.options, set.state.only = set.options, set.only
	}
	for _, k := range m.keepTops() {
		m.keepTopStartOf(k)
	}
}

func (m *OutboundMonitoring) keepTopStartOf(k *keepTopState) {
	k.access.Lock()
	defer k.access.Unlock()
	if k.options == nil {
		return
	}
	m.keepTopRefreshLocked(k, m.reg())
	m.keepTopStepLocked(k, topOrder{})
}

// keepTopReload follows a hot reload of the outbounds: registry is the new one. Outbounds that
// are new and were never tested (a subscription's update brought them) start a pick once the
// last one is over, which keeps the kept ones that answer and tests the new ones: otherwise they
// would rest untested for as long as the kept ones answer.
func (m *OutboundMonitoring) keepTopReload(registry *monitoringRegistry) {
	for _, k := range m.keepTops() {
		m.keepTopReloadOf(k, registry)
	}
}

func (m *OutboundMonitoring) keepTopReloadOf(k *keepTopState, registry *monitoringRegistry) {
	k.access.Lock()
	defer k.access.Unlock()
	if k.options == nil {
		return
	}
	changed, added := m.keepTopRefreshLocked(k, registry)
	if added && !changed && k.on && !k.picking && k.kept != nil {
		m.logger.Info("KEEP TOP new outbounds that were never tested: going through the ones at rest again")
		m.keepTopStepLocked(k, topOrder{restart: true, refresh: true})
		return
	}
	m.keepTopStepLocked(k, topOrder{restart: changed})
}

// keepTopNoted takes the result of a test of tag, and what follows from it.
func (m *OutboundMonitoring) keepTopNoted(tag string) {
	if !m.parkLazy.Load() {
		return
	}
	for _, k := range m.keepTops() {
		m.keepTopNotedOf(k, tag)
	}
}

func (m *OutboundMonitoring) keepTopNotedOf(k *keepTopState, tag string) {
	k.access.Lock()
	defer k.access.Unlock()
	if _, managed := k.owners[tag]; !managed || !k.on {
		return
	}
	state := m.getState(tag)
	if state == nil || state.outbound != k.owners[tag] {
		return
	}
	state.mu.Lock()
	history, fromCache := state.history, state.from_cache
	state.mu.Unlock()
	if fromCache || history.Delay == 0 {
		return
	}
	ping := k.pings[tag]
	if ping == nil {
		ping = &topPing{}
		k.pings[tag] = ping
	}
	ping.Delay, ping.Time, ping.pick = k.keepTopDelay(int32(history.Delay)), history.Time.Unix(), k.pick
	if pingTimedOut(ping.Delay) {
		ping.Delay = timeoutPing
		ping.fails++
		m.keepTopOnceMoreLocked(k, tag, ping)
	} else {
		ping.Good = ping.Delay
		ping.fails = 0
	}
	m.takePlace(tag, ping, &history)
	m.keepTopEvaluateLocked(k)
}

// keepTopEvaluate looks at what changed without a test: a selection, the stage's deadline.
func (m *OutboundMonitoring) keepTopEvaluate() {
	if !m.parkLazy.Load() || m.ctx.Err() != nil {
		return
	}
	for _, k := range m.keepTops() {
		m.keepTopEvaluateOf(k)
	}
}

func (m *OutboundMonitoring) keepTopEvaluateOf(k *keepTopState) {
	k.access.Lock()
	defer k.access.Unlock()
	m.keepTopEvaluateLocked(k)
}

// keepTopTimed is the timer's look. A step may set the timer again while the look before still waits
// for access: that one sees all there is to see, another beside it would only do its work twice.
func (m *OutboundMonitoring) keepTopTimed(k *keepTopState) {
	if !m.parkLazy.Load() || m.ctx.Err() != nil || !k.timerWaits.CompareAndSwap(false, true) {
		return
	}
	k.access.Lock()
	defer k.access.Unlock()
	k.timerWaits.Store(false) // before the look: what changes from here on needs the next one
	m.keepTopEvaluateLocked(k)
}

// keepTopEvaluateLocked moves the pick to its next stage once this one's pings are in, starts a
// new pick once every kept outbound timed out, drops the kept ones that stopped answering (with
// answering), and takes the outbound a selector selected out of rest.
func (m *OutboundMonitoring) keepTopEvaluateLocked(k *keepTopState) {
	if k.closed.Load() || !k.on || (!k.picking && k.kept == nil) {
		return
	}
	defer m.keepTopArmLocked(k)
	resting := m.keepTopResting() // no new pick, see h_keep_top_rest.go
	searchChanged := m.keepTopWatchSearchersLocked(k, time.Now())
	pinned := m.keepTopPinnedLocked(k)
	var order topOrder
	step := false
	switch {
	case k.picking:
		step = m.keepTopStageOverLocked(k, time.Now())
	default:
		now := time.Now()
		delays := make(map[string]int32, len(k.kept))
		dead, deadOthers, alive := 0, 0, 0
		for tag := range k.kept {
			if ping := k.pings[tag]; ping != nil && ping.pick != 0 && !ping.failedOnce() {
				delays[tag] = ping.Delay
				if pingTimedOut(ping.Delay) {
					dead++
					// one that is used only because it is, or was, pinned takes no place
					if _, guest := k.guests[tag]; !guest && !slices.Contains(pinned, tag) {
						deadOthers++
					}
				} else if _, guest := k.guests[tag]; !guest && pingAlive(ping.Delay) {
					alive++
				}
			} else {
				delays[tag] = 0
			}
		}
		switch {
		case dead == len(k.kept) && !resting:
			step, order.restart = true, true
			m.logger.Info("KEEP TOP every kept outbound timed out, looking for others")
		case k.options.Answering:
			// the kept ones that answer, also after the pick; but the pinned: they are used,
			// answering or not
			for _, tag := range pinned {
				delete(delays, tag)
			}
			if keep := withoutTimedOut(delays); keep != nil {
				dropped := len(delays) - len(keep)
				for _, tag := range pinned {
					if _, is := k.kept[tag]; is {
						keep = append(keep, tag)
					}
				}
				step, order.keep = true, keep
				m.logger.Info("KEEP TOP ", dropped, " of the ", len(k.kept), " kept outbounds stopped answering, they rest")
			}
		case deadOthers > 0 && !resting:
			// one of the fastest few stopped answering: another takes its place
			step, order.restart, order.fill = true, true, true
			k.had = alive
			m.logger.Info("KEEP TOP ", deadOthers, " of the ", len(k.kept), " kept outbounds stopped answering, looking for others in their place")
		}
		if misplaced := k.misplacedLocked(pinned, now); !step && !resting && len(misplaced) > 0 {
			step = true
			m.logger.Info("KEEP TOP ", len(misplaced), " of the ", len(k.kept), " kept outbounds are not", k.places, ", they rest")
			if k.options.Answering || k.options.Count <= 0 {
				order.keep = make([]string, 0, len(k.kept))
				for tag := range k.kept {
					if !slices.Contains(misplaced, tag) {
						order.keep = append(order.keep, tag)
					}
				}
			} else {
				// one of the fastest few: another takes its place
				order.restart, order.fill = true, true
				k.had = max(alive-len(misplaced), 0)
			}
		}
		if !step && !resting && !k.recheckAt.IsZero() && !now.Before(k.recheckAt) {
			if room, resting := m.keepTopRoomLocked(k); room > 0 && len(resting) > 0 {
				step, order.restart, order.fill = true, true, true
				k.had = alive
				k.rechecks++
				m.logger.Info("KEEP TOP ", room, " more may be kept: testing the ", len(resting), " at rest again")
			}
		}
		if !step && !resting && !k.refreshAt.IsZero() && !now.Before(k.refreshAt) {
			k.refreshAt = time.Time{}
			if room, _ := m.keepTopRoomLocked(k); room <= 0 {
				step, order.restart, order.refresh = true, true, true
				m.logger.Info("KEEP TOP refresh: going through the ones at rest again, the kept ones that answer stay")
			}
		}
		if !step {
			if back := m.keepTopBackLocked(k, now); len(back) > 0 {
				step, order.add = true, back
				m.logger.Info("KEEP TOP ", len(back), " outbounds at rest answer again, they are used")
			}
		}
	}
	if !step {
		for _, tag := range pinned {
			if !slices.Contains(k.loaded, tag) {
				step, order.asIs = true, true
				break
			}
		}
	}
	if !step && searchChanged {
		// one began searching, or is through, or has no place any more: what is used changes
		step, order.asIs = true, true
	}
	if !step && !k.picking {
		// one that was used only because it was pinned, or selected, is so no longer
		for tag := range k.guests {
			if !slices.Contains(pinned, tag) {
				step, order.asIs = true, true
				break
			}
		}
	}
	if step {
		m.keepTopStepLocked(k, order)
	}
}

// keepTopRefreshLocked reads the lazy outbounds and endpoints of registry. An outbound that is new,
// or was replaced, has no ping of this run: its last result, cached, only orders the tests. It
// reports whether a kept outbound was replaced or is gone, and whether an outbound under a new tag
// has no result at all, of this run or a cached one.
func (m *OutboundMonitoring) keepTopRefreshLocked(k *keepTopState, registry *monitoringRegistry) (changed, added bool) {
	if k.owners == nil {
		k.owners = make(map[string]adapter.Outbound)
	}
	if k.pings == nil {
		k.pings = make(map[string]*topPing)
	}
	var helpers map[string]struct{}
	if k.options != nil {
		helpers = tagSet(k.options.Helpers)
	}
	separate := separateTags(k.options)
	var tags []string
	// the lazy endpoints too (the clients: WireGuard, OpenVPN, ...), after the outbounds
	candidates := m.outboundManager.Outbounds()
	for _, endpoint := range m.endpointManager.Endpoints() {
		candidates = append(candidates, endpoint)
	}
	for _, outbound := range candidates {
		tag := outbound.Tag()
		state := registry.outbounds[tag]
		if _, isLazy := outbound.(adapter.LazyOutbound); !isLazy || state == nil || state.outbound != outbound {
			continue
		}
		if _, helps := helpers[tag]; helps {
			continue // used while one that goes through it is (withDetours), never chosen
		}
		if _, is := separate[tag]; is {
			continue // a separate keep top has it
		}
		if _, is := k.only[tag]; !is && k.only != nil {
			continue
		}
		tags = append(tags, tag)
		if k.owners[tag] == outbound {
			continue
		}
		if _, was := k.kept[tag]; was {
			changed = true
		}
		_, known := k.owners[tag]
		k.owners[tag] = outbound
		state.mu.Lock()
		history := state.history
		state.mu.Unlock()
		if !known && history.Delay == 0 {
			added = true
		}
		delete(k.pings, tag)
		if history.Delay != 0 {
			ping := &topPing{Delay: k.keepTopDelay(int32(history.Delay)), Time: history.Time.Unix(), Good: int32(history.LastGood)}
			m.takePlace(tag, ping, &history)
			if pingTimedOut(ping.Delay) {
				ping.Delay = timeoutPing
			} else {
				ping.Good = ping.Delay
			}
			k.pings[tag] = ping
		}
	}
	places := make(map[string]int, len(tags))
	for i, tag := range tags {
		places[tag] = i
	}
	for tag := range k.owners {
		if _, managed := places[tag]; !managed {
			if _, was := k.kept[tag]; was {
				changed = true
			}
			delete(k.owners, tag)
			delete(k.pings, tag)
		}
	}
	k.tags = tags
	k.groups = nil
	if k.options != nil {
		for _, group := range k.options.Groups {
			k.groups = append(k.groups, newTopGroup(group, tags, places))
		}
	}
	return changed, added
}

// keepTopStopLocked forgets the pick: nothing rests.
func (m *OutboundMonitoring) keepTopStopLocked(k *keepTopState) {
	k.on, k.kept, k.picking, k.round, k.hold, k.loaded, k.batch = false, nil, false, 0, time.Time{}, nil, nil
	k.guests = nil
	k.fill, k.had, k.rechecks, k.recheckAt = false, 0, 0, time.Time{}
	k.refreshAt, k.refreshing = time.Time{}, false
	k.searching = nil
	k.tellLocked()
	if k.timer != nil {
		k.timer.Stop()
	}
}

// keepTopPinnedLocked are the lazy outbounds a selector has selected, the ones the options pin,
// and the ones held (adapter.HeldLazy), sorted: what the user chose is used, whatever its ping, beside the fastest.
func (m *OutboundMonitoring) keepTopPinnedLocked(k *keepTopState) []string {
	var pinned []string
	if k.options != nil {
		for _, tag := range k.options.Pinned {
			if _, managed := k.owners[tag]; managed && !slices.Contains(pinned, tag) {
				pinned = append(pinned, tag)
			}
		}
		// each group's fastest (keep_top.groups)
		for _, group := range k.groups {
			for _, tag := range group.best(k.pings) {
				if !slices.Contains(pinned, tag) {
					pinned = append(pinned, tag)
				}
			}
		}
	}
	// held by what needs the real one (a DNS server its endpoint): it runs anyway
	for tag, owner := range k.owners {
		if held, isHeld := owner.(adapter.HeldLazy); isHeld && held.Held() && !slices.Contains(pinned, tag) {
			pinned = append(pinned, tag)
		}
	}
	for _, outbound := range m.outboundManager.Outbounds() {
		group, isGroup := outbound.(adapter.OutboundGroup)
		if !isGroup {
			continue
		}
		if _, selects := group.(interface{ SelectOutbound(tag string) bool }); !selects {
			continue // a group that chooses by itself chooses among the ones in use
		}
		selected := group.Selected(N.NetworkTCP)
		if selected == nil {
			continue
		}
		if _, managed := k.owners[selected.Tag()]; managed && !slices.Contains(pinned, selected.Tag()) {
			pinned = append(pinned, selected.Tag())
		}
	}
	slices.Sort(pinned)
	return pinned
}

// keepTopStageOverLocked reports whether the stage can move on: an outbound of its batch has
// its result, or had keepTopStageWait without one and counts as not answering. After a round with
// no answer the next stage also waits for its time, or for an outbound to answer.
func (m *OutboundMonitoring) keepTopStageOverLocked(k *keepTopState, now time.Time) bool {
	tested := func(tag string) *topPing {
		if ping := k.pings[tag]; ping != nil && ping.pick == k.pick {
			return ping
		}
		return nil
	}
	if window, _ := m.keepTopWindowLocked(k, k.keepTopBatch(), now); window > k.window {
		return true // silent ones do not hold the next
	}
	wait := keepTopStageWait(len(k.batch))
	moved, late := len(k.batch) == 0, 0
	for _, tag := range k.batch {
		if tested(tag) != nil {
			moved = true
			continue
		}
		if now.Sub(k.batchAt[tag]) < wait {
			continue
		}
		ping := k.pings[tag]
		if ping == nil {
			ping = &topPing{}
			k.pings[tag] = ping
		}
		ping.Delay, ping.Time, ping.pick = timeoutPing, now.Unix(), k.pick
		moved = true
		late++
	}
	if late > 0 {
		m.logger.Warn("KEEP TOP ", late, " outbounds have no result after ", wait, ": counted as not answering")
	}
	if !moved {
		return false
	}
	if k.round == 0 || !now.Before(k.hold) && !m.keepTopResting() {
		return true
	}
	for _, tag := range k.loaded {
		if ping := tested(tag); ping != nil && pingAlive(ping.Delay) {
			if !k.places.leavesOut(tag, ping, true, now) {
				return true
			}
		}
	}
	return false
}

// keepTopClose stops the timer for good. The next look can be an hour away, and until then the timer
// kept the whole closed box in memory: 6 to 8 MB for each reconnect.
func (m *OutboundMonitoring) keepTopClose() {
	for _, k := range m.keepTops() {
		k.close()
	}
}

func (k *keepTopState) close() {
	k.closed.Store(true) // the tests' results that wait for access need no step any more
	k.access.Lock()
	defer k.access.Unlock()
	if k.timer != nil {
		k.timer.Stop()
	}
}

// keepTopArmLocked sets the timer for what a stage waits for: the first deadline of the tests of
// its batch, else the end of its hold.
func (m *OutboundMonitoring) keepTopArmLocked(k *keepTopState) {
	if k.closed.Load() {
		return
	}
	resting := m.keepTopResting() // keepTopWoken goes on, not a timer
	var at time.Time
	if k.on && k.picking {
		wait := keepTopStageWait(len(k.batch))
		for _, tag := range k.batch {
			if ping := k.pings[tag]; ping == nil || ping.pick != k.pick {
				if deadline := k.batchAt[tag].Add(wait); at.IsZero() || deadline.Before(at) {
					at = deadline
				}
			}
		}
		if window, next := m.keepTopWindowLocked(k, k.keepTopBatch(), time.Now()); window > k.window {
			at = time.Now()
		} else if !next.IsZero() && (at.IsZero() || next.Before(at)) {
			at = next
		}
		if at.IsZero() && k.round > 0 && !resting {
			at = k.hold
		}
	}
	recheckAt := m.keepTopRecheckLocked(k, at)
	if !resting {
		at = recheckAt
	}
	if k.on && !k.picking && k.kept != nil && !k.refreshAt.IsZero() && !resting && (at.IsZero() || k.refreshAt.Before(at)) {
		at = k.refreshAt
	}
	if k.on && len(k.searching) > 0 && !resting {
		// how the ones that search are doing is not told: it is looked at
		if poll := time.Now().Add(keepTopSearchPoll); at.IsZero() || poll.Before(at) {
			at = poll
		}
	}
	if at.IsZero() {
		if k.timer != nil {
			k.timer.Stop()
		}
		return
	}
	wait := max(time.Until(at), 10*time.Millisecond)
	if k.timer == nil {
		k.timer = time.AfterFunc(wait, func() { m.keepTopTimed(k) })
	} else {
		k.timer.Reset(wait)
	}
}

// keptStillGood reports whether none of the kept outbounds timed out and one of them answers,
// by their pings of this run. A kept outbound that died is replaced by a new pick, which keeps
// the ones that answer while it finds the others.
func keptStillGood(kept map[string]struct{}, pings map[string]*topPing) bool {
	alive := false
	for tag := range kept {
		ping := pings[tag]
		if ping == nil || ping.pick == 0 {
			continue
		}
		if pingTimedOut(ping.Delay) {
			return false
		}
		if pingAlive(ping.Delay) {
			alive = true
		}
	}
	return alive
}

// trimKept is the count fastest of the kept outbounds by the pings they already have, and the
// pinned ones beside them.
func trimKept(kept map[string]struct{}, count int, pinned []string, pings map[string]*topPing) map[string]struct{} {
	tags := make([]string, 0, len(kept))
	delays := make(map[string]int32, len(kept))
	for tag := range kept {
		if slices.Contains(pinned, tag) {
			continue
		}
		tags = append(tags, tag)
		if ping := pings[tag]; ping != nil && ping.pick != 0 {
			delays[tag] = ping.Delay
		}
	}
	// the ones that answer first, the fastest of them first
	sort.Slice(tags, func(i, j int) bool {
		a, b := delays[tags[i]], delays[tags[j]]
		if pingAlive(a) != pingAlive(b) {
			return pingAlive(a)
		}
		if a != b {
			return a < b
		}
		return tags[i] < tags[j]
	})
	var inKept []string
	for _, tag := range pinned {
		if _, is := kept[tag]; is {
			inKept = append(inKept, tag)
		}
	}
	if len(tags) > count {
		tags = tags[:count]
	}
	trimmed := make(map[string]struct{}, count)
	for _, tag := range withPinned(tags, inKept) {
		trimmed[tag] = struct{}{}
	}
	return trimmed
}

// keepTopStepLocked decides which of the lazy outbounds are used from here on, and puts the
// others to rest: the kept ones while they are good, else the next stage of the pick under way,
// or the first of a new one.
func (m *OutboundMonitoring) keepTopStepLocked(k *keepTopState, order topOrder) {
	if k.closed.Load() {
		return
	}
	defer m.keepTopArmLocked(k)
	options := k.options
	tags := k.tags
	total := len(tags)
	count := options.Count
	places := topPlaces{countries: normalizeCountries(options.Countries), sameCountry: options.SameCountry}
	// every outbound may be kept: the pick drops only the ones that do not answer, or of a place
	// that is left out, or slower than max_delay
	if options.Answering || count <= 0 {
		count = total
	}
	if total == 0 || (total <= count && !options.Answering && places.any() && options.MaxDelay <= 0) {
		// nothing to leave out
		was := k.on
		m.keepTopStopLocked(k)
		m.setActive(k, tags)
		if was {
			m.logger.Info("KEEP TOP using all ", total, " lazy outbounds")
		}
		return
	}
	now := time.Now()
	// warm: there is a pick, or its result, to go on from
	warm := k.on && (k.picking || k.kept != nil)
	pinned := m.keepTopPinnedLocked(k)
	current := struct {
		count   int
		places  topPlaces
		kept    map[string]struct{}
		picking bool
		pick    uint64
		round   int
		hold    time.Time
		loaded  []string
		batch   []string
	}{k.count, k.places, k.kept, k.picking, k.pick, k.round, k.hold, k.loaded, k.batch}
	k.on, k.count, k.places = true, count, places
	k.kept, k.picking, k.round, k.hold, k.batch = nil, false, 0, time.Time{}, nil
	fill := k.fill
	k.fill = false
	apply := func(loaded []string, what string) {
		batchAt := make(map[string]time.Time, len(k.batch))
		for _, tag := range k.batch {
			if at, was := k.batchAt[tag]; was && warm && k.pick == current.pick {
				batchAt[tag] = at
			} else {
				batchAt[tag] = now
			}
		}
		k.batchAt = batchAt
		k.tellLocked()
		changed := !warm || !slices.Equal(loaded, current.loaded)
		k.loaded = loaded
		woken := m.setActive(k, m.keepTopWithSearchersLocked(k, loaded))
		// the ones of the batch that were in use already did not come out of rest, which is
		// what tests the others
		if m.started {
			cycleID := max(m.cycleSeq.Load(), 1)
			for _, tag := range k.batch {
				asked := warm && k.pick == current.pick && slices.Contains(current.batch, tag) // by the step that put it in the batch
				if ping := k.pings[tag]; !asked && !slices.Contains(woken, tag) && (ping == nil || ping.pick != k.pick) {
					m.enqueueTask(&testTask{outboundTag: tag, cycleID: cycleID, reason: "keep top goes through it"})
				}
			}
		}
		switch {
		case !changed:
		case k.picking && warm && current.picking && k.pick == current.pick:
			m.logger.Debug("KEEP TOP ", what) // one of many steps of a pick
		default:
			m.logger.Info("KEEP TOP ", what)
		}
		// the pings so far order the next run's tests, also when this run ends without a close
		// (the iOS extension is killed, not stopped). A pick steps once for every outbound it
		// tests, and a save writes them all and syncs the disk: while it goes on they are saved
		// every saveEvery, not at each of its hundreds of steps
		if m.started && m.cacheDirty.Load() && (!k.picking || now.Sub(k.saved) >= saveEvery(len(m.reg().outbounds))) {
			m.cacheDirty.Store(false)
			k.saved = now
			_ = m.saveHistory()
		}
	}

	// the same outbounds stay while they are good; fewer of them, the fastest of those, with no
	// new pings; more of them, a new pick finds the others
	kept := current.kept
	if order.keep != nil && kept != nil {
		kept = make(map[string]struct{}, len(order.keep))
		for _, tag := range order.keep {
			if _, is := current.kept[tag]; is {
				kept[tag] = struct{}{}
			}
		}
	}
	if warm && !order.restart && len(kept) > 0 && count <= current.count && current.places.equal(places) {
		kept = cloneSet(kept)
		guests := make(map[string]struct{})
		for tag := range k.guests {
			if _, is := kept[tag]; !is {
				continue
			}
			if slices.Contains(pinned, tag) {
				guests[tag] = struct{}{}
			} else {
				delete(kept, tag) // no longer pinned, and the pick did not choose it: back to rest
			}
		}
		for _, tag := range pinned {
			if _, is := kept[tag]; !is {
				// selected, or pinned, while it rested: it is used, beside the fastest
				kept[tag] = struct{}{}
				guests[tag] = struct{}{}
			}
		}
		for _, tag := range order.add {
			if _, managed := k.owners[tag]; managed {
				kept[tag] = struct{}{}
				delete(guests, tag)
			}
		}
		// no more than count beside the pinned: fewer are asked for, or one is no longer pinned
		others := make(map[string]struct{}, len(kept))
		for tag := range kept {
			if !slices.Contains(pinned, tag) {
				others[tag] = struct{}{}
			}
		}
		if len(others) > count {
			kept = trimKept(kept, count, pinned, k.pings)
			for tag := range others {
				if _, is := kept[tag]; !is {
					delete(others, tag)
				}
			}
		}
		// a pinned one is used whatever its ping: it is the others that must be good
		if order.asIs || keptStillGood(others, k.pings) {
			k.kept, k.pick, k.guests = kept, current.pick, guests
			if len(order.add) > 0 {
				k.rechecks = 0
			}
			loaded := make([]string, 0, len(kept))
			for tag := range kept {
				loaded = append(loaded, tag)
			}
			slices.Sort(loaded)
			apply(loaded, fmt.Sprint("using ", len(loaded), " of the ", total, " lazy outbounds"))
			return
		}
	}

	var loading []string
	if warm && !order.restart && current.picking && current.count == count && current.places.equal(places) {
		// the pick under way goes on
		k.pick, k.round, k.hold, loading = current.pick, current.round, current.hold, current.batch
		k.fill = fill
	} else {
		k.fill = order.fill
		k.refreshing = order.refresh
		if !order.fill {
			k.had = 0
		}
		k.pickSeq++
		k.pick = k.pickSeq
		if warm {
			// the outbounds in use that answer need no other test, and stay while the pick
			// finds the others; nor do the ones in use tested just now, whatever the answer:
			// it is their failing that starts a new pick. Nor one whose test has given its
			// result and is still ending: a new test of it would join that one, and bring
			// nothing
			loaded := tagSet(current.loaded) // thousands, with answering
			for _, tag := range tags {
				ping := k.pings[tag]
				if ping == nil || current.pick == 0 || ping.pick != current.pick {
					continue
				}
				_, inUse := loaded[tag]
				switch {
				case inUse && (pingAlive(ping.Delay) || now.Sub(time.Unix(ping.Time, 0)) < recentResult):
					ping.pick = k.pick
				case m.keepTopTestEnding(tag):
					ping.pick = k.pick
				}
			}
		}
	}
	input := topPlanInput{
		tags: tags, pings: k.pings, pick: k.pick, count: count, batch: options.Batch, places: places,
		quick: options.Quick, pinned: pinned, loading: loading, now: now, fill: k.fill,
		// not a refresh: it looks for ones faster than the kept, which answer already
		firstFound: options.FirstFound && !k.refreshing, firstFoundCount: options.FirstFoundCount,
	}
	if k.refreshing {
		input.retry = keepTopRefresh(options)
	}
	input.batch = k.keepTopBatch()
	k.window = input.batch
	if len(loading) > 0 && input.batch > 0 {
		// more while the ones under test are silent; and what is under test stays, also once one
		// answered and the window is batch again
		k.picking, k.batch = true, loading
		k.window, _ = m.keepTopWindowLocked(k, input.batch, now)
		k.picking, k.batch = false, nil
		testing := 0
		for _, tag := range loading {
			if ping := k.pings[tag]; ping == nil || ping.pick != k.pick {
				testing++
			}
		}
		input.batch = max(k.window, testing)
	}
	plan := planKeepTop(input)
	again := ""
	if plan.exhausted {
		// none answered: through them again, from the ones that worked before, and not faster
		// than keepTopRoundWait
		k.pickSeq++
		k.pick = k.pickSeq
		k.round++
		k.hold = now.Add(keepTopRoundWait(k.round))
		k.fill = false
		input.pick, input.loading, input.fill = k.pick, nil, false
		plan = planKeepTop(input)
		again = "none of them answered, going through them again: "
	}
	if plan.best > 0 {
		k.round, k.hold = 0, time.Time{}
	}
	k.batch = plan.batch
	where := places.String()
	switch {
	case plan.exhausted:
		// none may be kept: all of places that are left out. The groups need outbounds to use: the ones
		// they have, else the first to test.
		k.picking = true
		var loaded []string
		if warm {
			for _, tag := range current.loaded {
				if slices.Contains(tags, tag) {
					loaded = append(loaded, tag)
				}
			}
		}
		if len(loaded) == 0 {
			loaded = testOrder(tags, k.pings)
			if len(loaded) > input.batch && input.batch > 0 {
				loaded = loaded[:input.batch]
			}
		}
		for _, tag := range pinned {
			if !slices.Contains(loaded, tag) {
				loaded = append(loaded, tag)
			}
		}
		apply(loaded, fmt.Sprint("none of the ", total, " lazy outbounds can be kept", where, ", using ", len(loaded), " of them"))
	case plan.final:
		k.kept = make(map[string]struct{}, len(plan.load))
		for _, tag := range plan.load {
			k.kept[tag] = struct{}{}
		}
		k.guests = make(map[string]struct{})
		for _, tag := range plan.load[min(plan.best, len(plan.load)):] { // the pinned, after the best
			k.guests[tag] = struct{}{}
		}
		how := "keeping "
		switch {
		case plan.early && k.fill:
			how = "the free places are filled: keeping "
		case plan.early && input.firstFound:
			how = fmt.Sprint(input.firstFoundTarget(), " of them answered (first_found), the fastest kept: keeping ")
		case plan.early:
			how = "the rest were slower by their last pings: keeping "
		}
		if plan.best > k.had {
			k.rechecks = 0 // it found some: the next look at the ones at rest is the first again
		}
		k.fill, k.refreshing = false, false
		k.refreshAt = time.Time{}
		if refresh := keepTopRefresh(options); refresh > 0 {
			k.refreshAt = now.Add(refresh)
		}
		apply(plan.load, fmt.Sprint(how, len(plan.load), " of the ", total, " lazy outbounds", where, ", the others rest"))
	default:
		k.picking = true
		apply(plan.load, fmt.Sprint(again, "testing ", len(plan.batch), " of the ", total, " lazy outbounds beside the ", plan.best, " best so far", where, ", ", plan.left, " more to come"))
	}
}

// keepTopTestEnding reports a test of tag that is still marked as running: when keep top has its
// result already, the test is in its last steps.
func (m *OutboundMonitoring) keepTopTestEnding(tag string) bool {
	state := m.getState(tag)
	if state == nil {
		return false
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	return state.testing
}

func tagSet(tags []string) map[string]struct{} {
	set := make(map[string]struct{}, len(tags))
	for _, tag := range tags {
		set[tag] = struct{}{}
	}
	return set
}

func cloneSet(set map[string]struct{}) map[string]struct{} {
	clone := make(map[string]struct{}, len(set)+1)
	for tag := range set {
		clone[tag] = struct{}{}
	}
	return clone
}
