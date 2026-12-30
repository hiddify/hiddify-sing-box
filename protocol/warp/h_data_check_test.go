package warp

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// hDataTunnel is a tunnel whose handshake is through; dial says what passes.
type hDataTunnel struct {
	outbound.Adapter
	status atomic.Value
	dial   func(ctx context.Context, destination M.Socksaddr) (net.Conn, error)
	// cutAfter packets nothing passes any more; never when 0
	cutAfter, packets atomic.Int32
}

type hCountingConn struct {
	net.Conn
	tunnel *hDataTunnel
}

func (c *hCountingConn) Write(p []byte) (int, error)      { c.tunnel.packets.Add(1); return len(p), nil }
func (c *hCountingConn) SetWriteDeadline(time.Time) error { return nil }
func (c *hCountingConn) Close() error                     { return nil }

func hNewDataTunnel(dial func(ctx context.Context, destination M.Socksaddr) (net.Conn, error)) *hDataTunnel {
	tunnel := &hDataTunnel{Adapter: outbound.NewAdapter("test", "tunnel", []string{N.NetworkTCP}, nil), dial: dial}
	tunnel.traffic(0, 0)
	return tunnel
}

func (t *hDataTunnel) traffic(sent, received int64) {
	t.status.Store("last_handshake_time_sec=" + itoa(time.Now().Unix()) + "\ntx_bytes=" + itoa(sent) + "\nrx_bytes=" + itoa(received) + "\n")
}

func (t *hDataTunnel) IpcGet() (string, error) { return t.status.Load().(string), nil }

func (t *hDataTunnel) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if network == N.NetworkUDP {
		return &hCountingConn{tunnel: t}, nil
	}
	if after := t.cutAfter.Load(); after > 0 && t.packets.Load() >= after {
		return hSilent(ctx, destination)
	}
	return t.dial(ctx, destination)
}

func (t *hDataTunnel) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

func hFastDataCheck(t *testing.T) {
	idle, stall, most, poll := dataCheckIdle, dataCheckStall, dataCheckMost, dataCheckPoll
	dataCheckIdle, dataCheckStall, dataCheckMost, dataCheckPoll = 200*time.Millisecond, 200*time.Millisecond, 2*time.Second, 10*time.Millisecond
	t.Cleanup(func() { dataCheckIdle, dataCheckStall, dataCheckMost, dataCheckPoll = idle, stall, most, poll })
}

func hSilent(ctx context.Context, _ M.Socksaddr) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// hServes answers the request of the check with size bytes of a body that says it is all.
func hServes(status string, size int, all int) func(context.Context, M.Socksaddr) (net.Conn, error) {
	return func(context.Context, M.Socksaddr) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			if _, err := http.ReadRequest(bufio.NewReader(server)); err != nil {
				return
			}
			server.Write([]byte("HTTP/1.1 " + status + "\r\nConnection: close\r\nContent-Length: " + itoa(int64(all)) + "\r\n\r\n"))
			server.Write(make([]byte, size))
			if size == all {
				server.Close()
			}
		}()
		return client, nil
	}
}

func TestH_CheckData(t *testing.T) {
	hFastDataCheck(t)
	download := M.SocksaddrFromNetIP(dataCheckTargets[0])
	for name, test := range map[string]struct {
		dial func(context.Context, M.Socksaddr) (net.Conn, error)
		err  string
	}{
		"data passes":         {dial: hServes("200 OK", dataCheckDownload, dataCheckDownload)},
		"the server refuses":  {dial: hServes("403 Forbidden", 17, 17)},
		"only the handshake":  {dial: hSilent, err: "nothing came"},
		"it stalls":           {dial: hServes("200 OK", 20<<10, dataCheckDownload), err: "stalled after"},
		"no answer after SYN": {dial: func(context.Context, M.Socksaddr) (net.Conn, error) { client, _ := net.Pipe(); return client, nil }, err: "stalled after 0 bytes"},
		"the download server is down": {dial: func(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
			if destination == download {
				return hSilent(ctx, destination)
			}
			client, _ := net.Pipe()
			return client, nil
		}},
	} {
		t.Run(name, func(t *testing.T) {
			err := checkData(context.Background(), hNewDataTunnel(test.dial))
			if test.err == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, test.err)
			}
		})
	}
	cut := hNewDataTunnel(hServes("200 OK", dataCheckDownload, dataCheckDownload))
	cut.cutAfter.Store(110)
	require.ErrorContains(t, checkData(context.Background(), cut), "cut off within", "the download alone passes")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, checkData(ctx, hNewDataTunnel(hSilent)), context.Canceled)
}

// Behind a filter that lets only the handshake through, auto mode leaves the tunnel: it is not ready, not rated
// as one that works, and not the first choice of the next start. With data, all of that is so.
func TestH_AutoModeGoesByData(t *testing.T) {
	for name, passes := range map[string]bool{"data passes": true, "only the handshake": false} {
		t.Run(name, func(t *testing.T) {
			hFastDataCheck(t)
			dial := hSilent
			if passes {
				dial = hServes("200 OK", dataCheckDownload, dataCheckDownload)
			}
			cache := &hFakeCacheFile{store: map[string]*adapter.SavedBinary{}}
			ep := hNewWARP(t, service.ContextWith[adapter.CacheFile](hTestContext(t), cache), option.WARPEndpointOptions{Mode: modeAuto, Scanner: &option.WARPScannerOptions{Enabled: true}})
			ep.registerWith = func(string) (*warpProfile, error) { return nil, net.ErrClosed } // the next start stops here
			t.Cleanup(func() { ep.Close(); <-ep.session().finished })
			ep.active.Store(modeWireGuard)
			ep.endpoint = hNewDataTunnel(dial)
			ep.unconfirmed.Store(true)
			require.NotEqual(t, adapter.StatusReady, ep.Status(), "the handshake alone")
			ep.confirmAuto(ep.session(), modeWireGuard)
			require.Equal(t, passes, !ep.modeFailed(modeWireGuard))
			require.Equal(t, passes, ep.lastTunnel() == modeWireGuard)
			require.Equal(t, passes, adapter.IsReady(ep))
		})
	}
}

// The scanner goes by the handshake: what carried nothing is tried after everything else.
func TestH_WithoutDataComesLast(t *testing.T) {
	var without withoutData
	endpoint := netip.MustParseAddrPort("162.159.192.1:2408")
	without.add(endpoint, "sip")
	require.Equal(t, []netip.AddrPort{endpoint}, without.exclude())
	require.Equal(t, []string{"", "quic", "sip"}, without.last([]string{"sip", "", "quic"}))
	for i := range 2 * withoutDataMost {
		without.add(netip.AddrPortFrom(endpoint.Addr(), uint16(i+1)), "")
	}
	require.Len(t, without.exclude(), withoutDataMost)
	without.clear()
	require.Empty(t, without.exclude())
	require.Equal(t, []string{"sip", "quic"}, without.last([]string{"sip", "quic"}))
}

// A tunnel that worked is checked again when much goes out and nothing comes in, not when it is quiet or busy.
func TestH_CutOffIsNoticed(t *testing.T) {
	hFastDataCheck(t)
	ep := hNewWARP(t, hTestContext(t), option.WARPEndpointOptions{Mode: modeAuto})
	checks := new(atomic.Int32)
	tunnel := hNewDataTunnel(func(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
		checks.Add(1)
		return hSilent(ctx, destination)
	})
	ep.endpoint = tunnel
	var silence cutOff
	look := func(sent, received int64) error {
		tunnel.traffic(sent, received)
		return silence.check(context.Background(), ep)
	}
	require.NoError(t, look(100_000, 900_000), "the first look only counts")
	require.NoError(t, look(100_300, 900_096), "a keepalive and a handshake")
	require.NoError(t, look(200_000, 1_900_000), "traffic")
	require.Zero(t, checks.Load())
	require.ErrorContains(t, look(210_000, 1_900_092), "nothing came")
	require.NotZero(t, checks.Load())
}

// The check of a start that another one replaced may end after that one began to wait for data: it does not call the
// new tunnel ready.
func TestH_OldCheckLeavesTheNewStartUnconfirmed(t *testing.T) {
	hFastDataCheck(t)
	ep := hNewWARP(t, hTestContext(t), option.WARPEndpointOptions{Mode: modeWireGuard, Scanner: &option.WARPScannerOptions{Enabled: true}})
	old := ep.session()
	session, _ := ep.beginSession()
	close(session.finished) // no start runs in it
	ep.unconfirmed.Store(true)
	ep.confirmEndpoint(old, modeWireGuard)
	require.True(t, ep.unconfirmed.Load())

	ep.endpoint = hNewDataTunnel(hServes("200 OK", dataCheckDownload, dataCheckDownload))
	ep.confirmEndpoint(session, modeWireGuard)
	require.False(t, ep.unconfirmed.Load(), "its own check ends it")
}
