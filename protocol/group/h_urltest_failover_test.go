package group

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// hLiveConn is a connection attached to a group: closed when the group interrupts.
type hLiveConn struct{ closed atomic.Bool }

func (c *hLiveConn) Close() error {
	c.closed.Store(true)
	return nil
}

func hFailoverGroup(t *testing.T) (*URLTest, *hLiveConn, []*hProbeOutbound) {
	server := hProbeServer(t)
	a, b, c := hProbe(t, server, "a", 60*time.Millisecond), hProbe(t, server, "b", 5*time.Millisecond), hProbe(t, server, "c", 30*time.Millisecond)
	for _, member := range []*hProbeOutbound{a, b, c} {
		member.closed = map[string]bool{"closed.test": true}
	}
	group := hURLTest(t, option.URLTestOutboundOptions{Mode: C.URLTestModeFailover}, a, b, c)
	group.group.CheckOutbounds(context.Background(), false)
	require.Equal(t, "b", hSelected(group))
	live := new(hLiveConn)
	t.Cleanup(group.group.interruptGroup.Add(live, false)) // as a connection dialed through the group
	return group, live, []*hProbeOutbound{a, b, c}
}

// When no member answers (the network is down for a moment), a failover group stays where it
// is: there is no fastest member to move to, and upstream's move to the first member would close
// every live connection for nothing.
func TestH_URLTestFailoverStaysWhenNothingAnswers(t *testing.T) {
	group, live, members := hFailoverGroup(t)
	for _, member := range members {
		member.dead.Store(true)
	}
	_, err := group.URLTest(context.Background())
	require.NoError(t, err)
	require.Equal(t, "b", hSelected(group))
	require.False(t, live.closed.Load(), "live connections are not closed")

	for _, member := range members {
		member.dead.Store(false)
	}
	group.group.CheckOutbounds(context.Background(), false)
	require.Equal(t, "b", hSelected(group), "and is kept when it answers again")
	require.False(t, live.closed.Load())
}

// A connection a destination refused is no proof that the selected member failed: a failover
// group tests the member again before it leaves it, and stays when it answers.
func TestH_URLTestFailoverRefusedDestinationKeepsSelection(t *testing.T) {
	group, live, _ := hFailoverGroup(t)
	_, err := group.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("closed.test:80"))
	require.Error(t, err)
	require.Eventually(t, func() bool {
		return group.group.historyOf(group.Selected(N.NetworkTCP), N.NetworkTCP) != nil
	}, 5*time.Second, 10*time.Millisecond, "the selected member is tested again")
	require.Equal(t, "b", hSelected(group))
	require.False(t, live.closed.Load(), "live connections are not closed")
}

// The same for a connection the router dialed through the selected member itself: it deletes
// the member's result and asks the group to check (route.ConnectionManager).
func TestH_URLTestFailoverUpdateCheckTestsFirst(t *testing.T) {
	group, live, members := hFailoverGroup(t)
	group.group.history.DeleteURLTestHistory("b")
	group.PerformUpdateCheck()
	require.Eventually(t, func() bool {
		return group.group.historyOf(members[1], N.NetworkTCP) != nil
	}, 5*time.Second, 10*time.Millisecond)
	require.Equal(t, "b", hSelected(group))
	require.False(t, live.closed.Load())
}

// A selected member that really is down is left as soon as the test confirms it.
func TestH_URLTestFailoverLeavesFailedMember(t *testing.T) {
	group, live, members := hFailoverGroup(t)
	members[1].refuse.Store(true)
	_, err := group.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("example.com:80"))
	require.Error(t, err)
	require.Eventually(t, func() bool { return hSelected(group) == "c" }, 5*time.Second, 10*time.Millisecond, "moved to the fastest other member")
	require.True(t, live.closed.Load(), "connections through the failed member are closed")
}
