package psiphon

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"

	psiphon "github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"
	"github.com/stretchr/testify/require"
)

// hLostTunnel runs an outbound whose tunnel core connects and, as the real one once it has connected,
// does not stop by itself. It returns the starts of a core.
func hLostTunnel(t *testing.T, options option.PsiphonOutboundOptions) (*Outbound, chan struct{}) {
	wait, poll := lostTunnelWait, lostTunnelPoll
	lostTunnelWait, lostTunnelPoll = 100*time.Millisecond, 10*time.Millisecond
	options.DataDirectory = t.TempDir()
	out := newTestOutbound(t, options)
	out.ctx, out.cancel = context.WithCancel(context.Background()) // the test network manager has no monitor
	out.psiphon.ctx = out.ctx
	starts := make(chan struct{}, 10)
	out.connectWith = func() error {
		ctx, cancel := context.WithCancel(out.ctx)
		runDone := make(chan struct{})
		out.psiphon.access.Lock()
		out.psiphon.cancel, out.psiphon.runDone = cancel, runDone
		out.psiphon.access.Unlock()
		out.psiphon.controller.Store(new(psiphon.Controller))
		out.psiphon.setConnected(true)
		go func() {
			<-ctx.Done()
			close(runDone)
		}()
		starts <- struct{}{}
		return nil
	}
	require.NoError(t, out.PostStart())
	t.Cleanup(func() {
		require.NoError(t, out.Close())
		lostTunnelWait, lostTunnelPoll = wait, poll
	})
	select {
	case <-starts:
	case <-time.After(5 * time.Second):
		t.Fatal("not started")
	}
	return out, starts
}

// hLose loses the tunnel, with no other in its place.
func hLose(out *Outbound) {
	out.psiphon.controller.Store(nil)
	out.psiphon.setConnected(false)
}

// A first hop whose tunnel is lost searches again when the tunnel core does not replace it. The core
// never stops once it had a tunnel, so the outbound waited for good.
func TestH_PsiphonLostTunnelSearchesAgain(t *testing.T) {
	out, starts := hLostTunnel(t, option.PsiphonOutboundOptions{})
	require.NotNil(t, out.scanner)
	time.Sleep(3 * lostTunnelWait)
	require.Empty(t, starts, "the tunnel is up")
	for range 2 {
		hLose(out)
		select {
		case <-starts:
		case <-time.After(3 * time.Second):
			t.Fatal("the lost tunnel was not searched for again")
		}
		require.Eventually(t, func() bool { return adapter.IsReady(out) }, time.Second, 5*time.Millisecond)
	}
}

// A tunnel the core replaces in time is left alone.
func TestH_PsiphonReplacedTunnelStays(t *testing.T) {
	out, starts := hLostTunnel(t, option.PsiphonOutboundOptions{})
	for range 3 {
		out.psiphon.setConnected(false)
		time.Sleep(lostTunnelWait / 3)
		out.psiphon.setConnected(true)
		time.Sleep(lostTunnelWait / 3)
	}
	time.Sleep(3 * lostTunnelWait)
	require.Empty(t, starts)
	require.True(t, adapter.IsReady(out))
}

// Behind another proxy there is nothing to search: the core goes on by itself.
func TestH_PsiphonLostTunnelBehindProxy(t *testing.T) {
	out, starts := hLostTunnel(t, option.PsiphonOutboundOptions{UpstreamProxyURL: "socks5://127.0.0.1:1"})
	require.Nil(t, out.scanner)
	hLose(out)
	time.Sleep(5 * lostTunnelWait)
	require.Empty(t, starts)
}
