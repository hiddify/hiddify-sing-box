package masque

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/masque/connectip"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"

	"github.com/stretchr/testify/require"
)

// hCuttingConn drops everything once more than cutAfter packets went out.
type hCuttingConn struct {
	*hDataConn
	cutAfter int
}

func (c *hCuttingConn) WritePacket(b []byte) ([]byte, error) {
	if len(c.sentTo()) >= c.cutAfter {
		return nil, nil
	}
	return c.hDataConn.WritePacket(b)
}

func TestH_FlowCheck(t *testing.T) {
	timeout := flowCheckTimeout
	flowCheckTimeout = 200 * time.Millisecond
	t.Cleanup(func() { flowCheckTimeout = timeout })
	tunnel := hCheckTunnel(10*time.Millisecond, time.Second)
	tunnel.options.DataCheck.Packets = 40

	good := hNewDataConn(DefaultDataCheckResolvers[:4]...)
	require.NoError(t, tunnel.checkFlow(context.Background(), good, good.close))
	require.False(t, good.isClosed())
	sent := good.sentTo()
	require.GreaterOrEqual(t, len(sent), 41)
	for _, destination := range sent[:40] {
		require.Equal(t, fillerIPv4, destination, "the packets go to nobody")
	}

	cut := &hCuttingConn{hNewDataConn(DefaultDataCheckResolvers[:4]...), 30}
	require.NoError(t, tunnel.checkData(context.Background(), cut, cut.close), "the DNS answers alone pass")
	err := tunnel.checkFlow(context.Background(), cut, cut.close)
	require.ErrorAs(t, err, new(*flowCutError))
	require.True(t, cut.isClosed())

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	given := hNewDataConn()
	require.ErrorIs(t, tunnel.checkFlow(ctx, given, given.close), context.Canceled, "given up is not cut off")
}

// hFlows are the connections of a tunnel whose flows are cut unless good says otherwise.
type hFlows struct {
	access  sync.Mutex
	calls   []string
	running atomic.Int32
	most    atomic.Int32
}

func hFlowTunnel(t *testing.T, good func(call int, endpoint string) bool) (*Tunnel, *hFlows) {
	t.Helper()
	flows := &hFlows{}
	originalConnect, originalData, originalFlow := connectTunnel, checkData, checkFlow
	t.Cleanup(func() {
		// the connections that lost still read what is put back here
		require.Eventually(t, func() bool {
			stacks := make([]byte, 1<<20)
			return !bytes.Contains(stacks[:runtime.Stack(stacks, true)], []byte("(*Tunnel).searchFlow"))
		}, 10*time.Second, time.Millisecond)
		require.Zero(t, flows.running.Load()) // tells the race detector that they ended
		connectTunnel, checkData, checkFlow = originalConnect, originalData, originalFlow
	})
	connectTunnel = func(_ context.Context, _ N.Dialer, _ aTLS.Config, _ *quic.Config, _ string, endpoint net.Addr, _ bool) (net.PacketConn, *http3.Transport, *connectip.Conn, *http.Response, error) {
		return nil, nil, nil, &http.Response{StatusCode: http.StatusOK}, nil
	}
	checkData = func(*Tunnel, context.Context, dataConn, func()) error { return nil }
	checkFlow = func(_ *Tunnel, ctx context.Context, _ dataConn, _ func()) error {
		running := flows.running.Add(1)
		defer flows.running.Add(-1)
		for most := flows.most.Load(); running > most && !flows.most.CompareAndSwap(most, running); most = flows.most.Load() {
		}
		flows.access.Lock()
		endpoint := flowEndpoint(ctx, &net.UDPAddr{}).String()
		flows.calls = append(flows.calls, endpoint)
		call := len(flows.calls)
		flows.access.Unlock()
		if good(call, endpoint) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
			return &flowCutError{errors.New("cut off")}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return &Tunnel{
		ctx:      ctx,
		logger:   log.NewNOPFactory().NewLogger("masque"),
		failures: make(map[bool]int),
		options: TunnelOptions{
			Mode:      ModeHTTP3,
			Endpoint:  net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.2:443")),
			DataCheck: DataCheckOptions{Enabled: true, Packets: 200, Flows: 6},
			FlowServers: func(net.Addr) []net.Addr {
				return []net.Addr{net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:443"))}
			},
		},
	}, flows
}

// After a cut the tunnel tries several connections at once, to the other servers too, and stays with the server
// that let one through.
func TestH_FlowSearchFindsServer(t *testing.T) {
	tunnel, flows := hFlowTunnel(t, func(call int, endpoint string) bool { return endpoint == "192.0.2.1:443" && call > 8 })
	conn, err := tunnel.connect(context.Background())
	require.NoError(t, err)
	require.Equal(t, "192.0.2.1:443", conn.endpoint.String())
	require.Equal(t, "192.0.2.1:443", tunnel.options.Endpoint.String())
	require.EqualValues(t, 6, flows.most.Load())
	require.Eventually(t, func() bool { return flows.running.Load() == 0 }, time.Second, time.Millisecond, "the others end")
	require.True(t, tunnel.flowsCut.Load())
}

// A line that is known to cut is searched at once, until its first connection passes again.
func TestH_FlowSearchRemembersTheLine(t *testing.T) {
	var cuts atomic.Bool
	cuts.Store(true)
	tunnel, flows := hFlowTunnel(t, func(call int, _ string) bool { return !cuts.Load() || call > 6 })
	var changes []bool
	tunnel.SetFlowsCut(true, func(cut bool) { changes = append(changes, cut) })
	_, err := tunnel.connect(context.Background())
	require.NoError(t, err)
	require.EqualValues(t, 6, flows.most.Load(), "no single connection first")
	require.Empty(t, changes)
	cuts.Store(false)
	_, err = tunnel.connect(context.Background())
	require.NoError(t, err)
	require.Equal(t, []bool{false}, changes)
}

// A line that cuts nothing gets one connection.
func TestH_FlowSearchNotNeeded(t *testing.T) {
	tunnel, flows := hFlowTunnel(t, func(int, string) bool { return true })
	_, err := tunnel.connect(context.Background())
	require.NoError(t, err)
	require.Len(t, flows.calls, 1)
	require.False(t, tunnel.flowsCut.Load())
}

func TestH_FlowSearchEnds(t *testing.T) {
	tunnel, flows := hFlowTunnel(t, func(int, string) bool { return false })
	_, err := tunnel.connect(context.Background())
	require.ErrorAs(t, err, new(*flowCutError))
	require.Len(t, flows.calls, 1+flowSearchMost)

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(10*time.Millisecond, cancel)
	start := time.Now()
	_, err = tunnel.connect(ctx)
	require.ErrorIs(t, err, context.Canceled)
	require.Less(t, time.Since(start), 200*time.Millisecond)

	tunnel.ResetConnection()
	require.False(t, tunnel.flowsCut.Load(), "another network may cut nothing")
}

// A connection that stalls is searched for in the same way, without a scan for another endpoint.
func TestH_FlowSearchAfterStall(t *testing.T) {
	tunnel, _ := hFlowTunnel(t, func(int, string) bool { return true })
	tunnel.options.NextEndpoint = func(net.Addr, bool) net.Addr { t.Error("scanned"); return nil }
	tunnel.stalled = &connection{endpoint: tunnel.options.Endpoint}
	tunnel.leaveStalled(context.Background())
	require.True(t, tunnel.flowsCut.Load())
}
