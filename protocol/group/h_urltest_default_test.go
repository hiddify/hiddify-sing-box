package group

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// hDefaultGroup: b is the fastest, then c, and a is slower than c by more than the tolerance.
func hDefaultGroup(t *testing.T) (*URLTest, *hLiveConn, []*hProbeOutbound) {
	server := hProbeServer(t)
	a, b, c := hProbe(t, server, "a", 150*time.Millisecond), hProbe(t, server, "b", 5*time.Millisecond), hProbe(t, server, "c", 30*time.Millisecond)
	for _, member := range []*hProbeOutbound{a, b, c} {
		member.closed = map[string]bool{"closed.test": true}
	}
	group := hURLTest(t, option.URLTestOutboundOptions{}, a, b, c)
	group.group.CheckOutbounds(context.Background(), false)
	require.Equal(t, "b", hSelected(group))
	live := new(hLiveConn)
	t.Cleanup(group.group.interruptGroup.Add(live, false))
	return group, live, []*hProbeOutbound{a, b, c}
}

// When no member answers (the network is down for a moment), the default mode stays where it is
// too: upstream moved to the first member and closed every live connection for nothing.
func TestH_URLTestDefaultStaysWhenNothingAnswers(t *testing.T) {
	group, live, members := hDefaultGroup(t)
	for _, member := range members {
		member.dead.Store(true)
	}
	_, err := group.URLTest(context.Background())
	require.NoError(t, err)
	require.Equal(t, "b", hSelected(group))
	require.False(t, live.closed.Load(), "live connections are not closed")
}

// A failed connection moves the group to the best other member, and leaves the live connections
// alone: upstream closed them all.
func TestH_URLTestDefaultFailedDialKeepsLiveConnections(t *testing.T) {
	group, live, members := hDefaultGroup(t)
	members[1].refuse.Store(true)
	_, err := group.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("example.com:80"))
	require.Error(t, err)
	require.Equal(t, "c", hSelected(group), "moved to the fastest other member")
	require.False(t, live.closed.Load(), "live connections are not closed")
}

// A dead member's connection is tried through the next member also when no member has a result
// yet, as at the start before the first test answered.
func TestH_URLTestFallbackBeforeAnyResult(t *testing.T) {
	server := hProbeServer(t)
	a, b := hProbe(t, server, "a", 0), hProbe(t, server, "b", 0)
	a.dead.Store(true)
	group := hURLTest(t, option.URLTestOutboundOptions{}, a, b)
	require.NoError(t, hGroupDial(group), "tried through b")
	require.Equal(t, int32(1), b.dials.Load())
	require.Equal(t, "b", hSelected(group))
}

// A UDP connection that cannot be opened through a dead member is opened through the next one, as
// a TCP connection is.
func TestH_URLTestUDPFallback(t *testing.T) {
	group, live, members := hDefaultGroup(t)
	members[1].dead.Store(true)
	conn, err := group.ListenPacket(context.Background(), M.ParseSocksaddr("example.com:53"))
	require.NoError(t, err)
	conn.Close()
	require.Equal(t, "c", group.Selected(N.NetworkUDP).Tag())
	require.False(t, live.closed.Load())
}
