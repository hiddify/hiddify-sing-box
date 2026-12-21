package awg

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/stretchr/testify/require"
)

// A send says why nothing went out. Only a closed bind answers net.ErrClosed, which the device
// takes for a tunnel going down and does not log; while the bind is open, a send with no
// connection fails with errNotConnected, and once a dial failed, with that dial's error: a dead
// detour reported as ErrClosed made the tunnel go silent, every handshake failing unlogged.
func TestH_BindSendSaysWhyNothingWentOut(t *testing.T) {
	dialer := &hNotReadyDialer{}
	dialer.failures.Store(1 << 20)
	peer := netip.MustParseAddrPort("127.0.0.1:9")
	bind := newBind(context.Background(), dialer, peer, nil).(*bind_adapter)
	ep, err := bind.ParseEndpoint(peer.String())
	require.NoError(t, err)
	require.ErrorIs(t, bind.Send([][]byte{{1}}, ep), net.ErrClosed, "not open")

	receive, _, err := bind.Open(0)
	require.NoError(t, err)
	err = bind.Send([][]byte{{1}}, ep)
	require.Error(t, err, "open, its connection not dialed yet")
	require.NotErrorIs(t, err, net.ErrClosed, "open, its connection not dialed yet")

	_, err = receive[0](make([][]byte, 1), make([]int, 1), make([]conn.Endpoint, 1)) // the receive loop dials, and fails
	require.NoError(t, err)
	err = bind.Send([][]byte{{1}}, ep)
	require.ErrorContains(t, err, "WireGuard is not ready yet", "the detour's error")
	require.NotErrorIs(t, err, net.ErrClosed)

	err = bind.Send([][]byte{{1}}, hOtherEndpoint{})
	require.Error(t, err)
	require.NotErrorIs(t, err, net.ErrClosed, "an endpoint of another bind is a programming error")

	bind.abort()
	require.ErrorIs(t, bind.Send([][]byte{{1}}, ep), net.ErrClosed, "closed")
}

// A connection that is made clears the last dial's error.
func TestH_BindSendAfterTheDialWorked(t *testing.T) {
	dialer := &hNotReadyDialer{}
	dialer.failures.Store(1)
	peer := netip.MustParseAddrPort("127.0.0.1:9")
	bind := newBind(context.Background(), dialer, peer, nil).(*bind_adapter)
	defer bind.abort()
	ep, err := bind.ParseEndpoint(peer.String())
	require.NoError(t, err)
	receive, _, err := bind.Open(0)
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 2 { // a failed dial, then one that works and reads
			_, _ = receive[0](make([][]byte, 1), make([]int, 1), make([]conn.Endpoint, 1))
		}
	}()
	require.Eventually(t, func() bool {
		return bind.Send([][]byte{{1}}, ep) == nil
	}, 5*time.Second, 10*time.Millisecond)
	bind.abort()
	<-done
}

type hOtherEndpoint struct{ conn.Endpoint }

func (hOtherEndpoint) DstIP() netip.Addr { return netip.MustParseAddr("127.0.0.1") }
