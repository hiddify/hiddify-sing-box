package monitoring

import (
	"fmt"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

const largeSubscription = 13000

// newLargeMonitor is a monitoring of a subscription of thousands, all of them in a group of keep
// top, and half of them helpers beside it.
func newLargeMonitor(t *testing.T) *OutboundMonitoring {
	outbounds := make([]adapter.Outbound, 0, 2*largeSubscription)
	var members, helpers []string
	for i := range largeSubscription {
		// as long as each other and alike at the start, as the names of a subscription are
		member := newTopLazy(fmt.Sprintf("Subscription | VLESS | %05d", i), M.Socksaddr{}, -1)
		helper := newTopLazy(fmt.Sprintf("Subscription | OTHER | %05d", i), M.Socksaddr{}, -1)
		outbounds = append(outbounds, member, helper)
		members, helpers = append(members, member.tag), append(helpers, helper.tag)
	}
	return newTestMonitor(t, nil, option.MonitoringOptions{
		KeepTop: &option.KeepTopOptions{
			Count: 10, Batch: 10, Helpers: helpers,
			Groups: []option.KeepTopGroupOptions{{Outbounds: members, Count: 10}},
		},
	}, outbounds...)
}

// With 13,000 outbounds in a group, every test's result cost some 88 million comparisons of tags
// under the lock of keep top: the results queued for it, and a start and a stop with them
// (hiddify-app#3163).
func TestH_KeepTopLargeGroupIsQuick(t *testing.T) {
	m := newLargeMonitor(t)
	begin := time.Now()
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize)) // nothing is tested yet
	t.Log("the first step took ", time.Since(begin))
	require.Less(t, time.Since(begin), 5*time.Second)

	const results = 50
	begin = time.Now()
	for i := range results {
		tag := fmt.Sprintf("Subscription | VLESS | %05d", largeSubscription-1-i)
		setHistory(m, tag, uint16(1000-i), false, nil)
		m.keepTopNoted(tag)
	}
	took := time.Since(begin)
	t.Log("a result took ", took/results)
	require.Less(t, took, 5*time.Second)

	m.keepTop.access.Lock()
	pinned := m.keepTopPinnedLocked(&m.keepTop)
	m.keepTop.access.Unlock()
	require.Len(t, pinned, 10)
	require.Contains(t, pinned, fmt.Sprintf("Subscription | VLESS | %05d", largeSubscription-results), "the fastest")
}

// What the core asks while it stops does not wait for a step of keep top.
func TestH_KeepTopAnswersDuringAStep(t *testing.T) {
	m := newTestMonitor(t, nil, option.MonitoringOptions{KeepTop: &option.KeepTopOptions{Count: 1, Batch: 1}},
		newTopLazy("a", M.Socksaddr{}, -1), newTopLazy("b", M.Socksaddr{}, -1), newTopLazy("c", M.Socksaddr{}, -1))
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	answers := make(chan bool, 2)
	m.keepTop.access.Lock() // a step is under way
	go func() {
		answers <- m.KeepTopSearching()
		answers <- m.KeepTopPicking()
	}()
	for range 2 {
		select {
		case answer := <-answers:
			require.True(t, answer)
		case <-time.After(5 * time.Second):
			m.keepTop.access.Unlock()
			t.Fatal("it waits for the step")
		}
	}
	m.keepTop.access.Unlock()

	m.SetKeepTop(nil)
	require.False(t, m.KeepTopSearching())
	require.False(t, m.KeepTopPicking())
}

// With answering every one of them may be kept, and a new pick looks at each of those in use.
func TestH_KeepTopLargeAnsweringIsQuick(t *testing.T) {
	m := newLargeMonitor(t)
	options := *m.keepTop.options
	options.Answering = true
	m.keepTop.options = &options
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	k := &m.keepTop
	k.access.Lock()
	defer k.access.Unlock()
	for i, tag := range k.tags {
		k.pings[tag] = &topPing{Delay: int32(100 + i%500), Time: time.Now().Unix(), pick: k.pick}
	}
	m.keepTopEvaluateLocked(&m.keepTop)
	require.False(t, k.picking)
	require.Len(t, k.kept, largeSubscription)
	begin := time.Now()
	m.keepTopStepLocked(&m.keepTop, topOrder{restart: true, refresh: true})
	t.Log("a new pick took ", time.Since(begin))
	require.Less(t, time.Since(begin), time.Second)
	require.Len(t, k.kept, largeSubscription, "the ones that answer stay")
}
