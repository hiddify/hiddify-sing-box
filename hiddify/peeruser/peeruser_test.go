package peeruser

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLookup(t *testing.T) {
	users := New([]Peer{
		{User: "office", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}},
		{User: "alice", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32"), netip.MustParsePrefix("fd00::2/128")}},
		{User: "", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.1.0/24")}},
	})
	require.Equal(t, "alice", users.Lookup(netip.MustParseAddr("10.0.0.2")), "most specific prefix wins")
	require.Equal(t, "alice", users.Lookup(netip.MustParseAddr("::ffff:10.0.0.2")), "4in6 is unmapped")
	require.Equal(t, "alice", users.Lookup(netip.MustParseAddr("fd00::2")))
	require.Equal(t, "office", users.Lookup(netip.MustParseAddr("10.0.0.9")))
	require.Empty(t, users.Lookup(netip.MustParseAddr("10.0.1.5")), "peer without user")
	require.Empty(t, users.Lookup(netip.MustParseAddr("192.168.1.1")))
	require.Empty(t, users.Lookup(netip.Addr{}))
}

func TestNoUsers(t *testing.T) {
	require.Empty(t, New([]Peer{{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}}).Lookup(netip.MustParseAddr("10.0.0.2")))
	users := New(nil)
	require.Empty(t, users.Lookup(netip.MustParseAddr("10.0.0.2")))
	_, _, loaded := users.Enter(netip.MustParseAddr("10.0.0.2"), nil, nil)
	require.True(t, loaded)
}

type testConn chan struct{}

func (c testConn) Close() error {
	close(c)
	return nil
}

// An address that goes to another peer takes none of the connections with it.
func TestH_UpdatePeers(t *testing.T) {
	address := netip.MustParseAddr("10.0.0.2")
	prefix := []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")}
	ben := Peer{User: "ben", Keys: "b", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.3/32")}}
	users := New([]Peer{{User: "anna", Keys: "a", AllowedIPs: prefix}, ben})
	annaConn, benConn := make(testConn), make(testConn)
	name, _, loaded := users.Enter(address, annaConn, nil)
	require.True(t, loaded)
	require.Equal(t, "anna", name)
	_, _, loaded = users.Enter(netip.MustParseAddr("10.0.0.3"), benConn, nil)
	require.True(t, loaded)

	users.Update([]Peer{ben, {User: "cleo", Keys: "c", AllowedIPs: prefix}})
	<-annaConn
	require.Equal(t, "cleo", users.Lookup(address))
	require.Equal(t, 1, users.Count())
	users.Update([]Peer{ben})
	_, _, loaded = users.Enter(address, make(testConn), nil)
	require.False(t, loaded, "nobody has this address")
	select {
	case <-benConn:
		t.Fatal("ben was disconnected")
	default:
	}
}
