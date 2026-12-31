package route

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type hDial struct {
	tag, destination string
	err              error
}

type hDialRecorder struct {
	mu    sync.Mutex
	dials []hDial
	route string // the last one told, with its destination
}

func (r *hDialRecorder) ObserveRoute(destination string, outbound string) {
	r.mu.Lock()
	r.route = destination + " " + outbound
	r.mu.Unlock()
}

func (r *hDialRecorder) ObserveDial(tag string, destination string, err error) {
	r.mu.Lock()
	r.dials = append(r.dials, hDial{tag, destination, err})
	r.mu.Unlock()
}

func (r *hDialRecorder) ObserveLookupFailure(string, string, error) {}

func (r *hDialRecorder) all() []hDial {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]hDial(nil), r.dials...)
}

// hDialOutbound is an outbound whose dials fail with err, or open a pipe whose far end server
// plays (by default it waits for the connection's end).
type hDialOutbound struct {
	err    error
	server func(remote net.Conn)
}

func (o *hDialOutbound) Type() string           { return "test" }
func (o *hDialOutbound) Tag() string            { return "proxy" }
func (o *hDialOutbound) Network() []string      { return []string{N.NetworkTCP, N.NetworkUDP} }
func (o *hDialOutbound) Dependencies() []string { return nil }
func (o *hDialOutbound) Status() adapter.Status { return adapter.StatusReady }
func (o *hDialOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if o.err != nil {
		return nil, o.err
	}
	local, remote := net.Pipe()
	if o.server != nil {
		go o.server(remote)
	} else {
		go func() {
			go io.Copy(io.Discard, remote) // as a socket buffers what the app sends
			<-ctx.Done()
			remote.Close()
		}()
	}
	return local, nil
}

func (o *hDialOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if o.err != nil {
		return nil, o.err
	}
	return net.ListenPacket("udp", "127.0.0.1:0")
}

// hServerAnswers reads the request and answers it, then waits for the end.
func hServerAnswers(remote net.Conn) {
	defer remote.Close()
	buffer := make([]byte, 64)
	if _, err := remote.Read(buffer); err != nil {
		return
	}
	remote.Write([]byte("world"))
	io.Copy(io.Discard, remote)
}

// hServerHangsUp reads the request and closes the connection without a byte: a server (or a
// proxy's exit) that takes every connection and answers none (hiddify-app #2991).
func hServerHangsUp(remote net.Conn) {
	buffer := make([]byte, 64)
	remote.Read(buffer)
	time.Sleep(50 * time.Millisecond) // a round trip: the request went out long before the end comes back
	remote.Close()
}

func hDialManager(t *testing.T) (context.Context, *ConnectionManager, *hDialRecorder) {
	t.Helper()
	recorder := &hDialRecorder{}
	ctx := service.ContextWithDefaultRegistry(context.Background())
	ctx = service.ContextWith[adapter.DialObserver](ctx, recorder)
	manager := NewConnectionManager(ctx, log.NewNOPFactory().NewLogger("connection"))
	require.NoError(t, manager.Start(adapter.StartStateInitialize, adapter.NewScope(ctx, log.NewNOPFactory().NewLogger("scope"))))
	return ctx, manager, recorder
}

// hRunConnection runs one TCP connection to site.example through outbound; app plays the app.
// It returns once onClose was called.
func hRunConnection(t *testing.T, ctx context.Context, manager *ConnectionManager, outbound N.Dialer, app func(conn net.Conn)) {
	t.Helper()
	closed := make(chan struct{})
	var once sync.Once
	onClose := func(error) { once.Do(func() { close(closed) }) }
	metadata := adapter.InboundContext{Network: N.NetworkTCP, Destination: M.ParseSocksaddr("site.example:443")}
	appConn, core := net.Pipe()
	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go manager.NewConnection(connCtx, outbound, core, metadata, onClose)
	app(appConn)
	select {
	case <-closed:
	case <-time.After(hAnswerWait + 5*time.Second):
		t.Fatal("onClose not called")
	}
}

// hAppAsks sends a request and reads until the connection ends.
func hAppAsks(conn net.Conn) {
	conn.Write([]byte("hello"))
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buffer := make([]byte, 64)
	conn.Read(buffer)
	conn.Close()
}

// A failed open is reported with its error, by the outbound and the destination's host.
func TestH_DialObserverHearsAFailedOpen(t *testing.T) {
	ctx, manager, recorder := hDialManager(t)
	refused := errors.New("refused")
	hRunConnection(t, ctx, manager, &hDialOutbound{err: refused}, func(conn net.Conn) { conn.Close() })
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer packetConn.Close()
	manager.NewPacketConnection(ctx, &hDialOutbound{err: refused}, bufio.NewPacketConn(packetConn),
		adapter.InboundContext{Network: N.NetworkUDP, Destination: M.ParseSocksaddr("site.example:443"), RouteOutbound: "select"}, func(error) {})
	require.Equal(t, "site.example select", recorder.route, "with what the rules chose, to be tried through nothing else")
	dials := recorder.all()
	require.Len(t, dials, 2)
	for _, dial := range dials {
		require.Equal(t, "proxy", dial.tag)
		require.Equal(t, "site.example", dial.destination)
		require.ErrorIs(t, dial.err, refused)
	}
}

// An open says nothing yet: a connection counts as answered when the destination's first byte
// comes back, once.
func TestH_DialObserverHearsTheAnswer(t *testing.T) {
	ctx, manager, recorder := hDialManager(t)
	hRunConnection(t, ctx, manager, &hDialOutbound{server: hServerAnswers}, func(conn net.Conn) {
		require.Empty(t, recorder.all(), "the open is not an answer")
		hAppAsks(conn)
	})
	dials := recorder.all()
	require.Len(t, dials, 1)
	require.Equal(t, "proxy", dials[0].tag)
	require.NoError(t, dials[0].err)
}

// The outbound opens the connection and ends it before any byte, while the app waits for an
// answer: a failure, though the open succeeded (hiddify-app #2991: a VLESS server took every
// connection and closed it unanswered, and its opens kept clearing the failures).
func TestH_DialObserverHearsAConnectionClosedUnanswered(t *testing.T) {
	ctx, manager, recorder := hDialManager(t)
	hRunConnection(t, ctx, manager, &hDialOutbound{server: hServerHangsUp}, hAppAsks)
	require.Eventually(t, func() bool { return len(recorder.all()) == 1 }, 3*time.Second, 5*time.Millisecond)
	dials := recorder.all()
	require.Equal(t, "proxy", dials[0].tag)
	require.Equal(t, "site.example", dials[0].destination)
	require.ErrorIs(t, dials[0].err, hErrNoAnswer)
}

// A server that takes the connection and stays silent is a failure too, while the app still waits:
// the app is the one that ends it, which says nothing. An answer that comes later still counts.
func TestH_DialObserverHearsASilentServer(t *testing.T) {
	ctx, manager, recorder := hDialManager(t)
	hRunConnection(t, ctx, manager, &hDialOutbound{server: func(remote net.Conn) {
		defer remote.Close()
		remote.Read(make([]byte, 64))
		time.Sleep(hAnswerWait + 500*time.Millisecond)
		remote.Write([]byte("world"))
	}}, func(conn net.Conn) {
		conn.Write([]byte("hello"))
		conn.Read(make([]byte, 64))
		conn.Close()
	})
	dials := recorder.all()
	require.Len(t, dials, 2)
	require.ErrorIs(t, dials[0].err, hErrSilent)
	require.NoError(t, dials[1].err)
}

// What is no failure of the outbound: the app ended the connection first (a Happy Eyeballs
// loser, a page left), or the app said nothing and the destination dropped the idle connection.
func TestH_DialObserverLeavesAloneWhatTheAppEnded(t *testing.T) {
	t.Run("app ended first", func(t *testing.T) {
		ctx, manager, recorder := hDialManager(t)
		hRunConnection(t, ctx, manager, &hDialOutbound{}, func(conn net.Conn) {
			conn.Write([]byte("hello"))
			conn.Close()
		})
		time.Sleep(100 * time.Millisecond)
		require.Empty(t, recorder.all())
	})
	t.Run("ended after an answer, or by the core", func(t *testing.T) {
		for _, tc := range []struct {
			answered bool
			err      error
			counted  int
		}{{false, nil, 1}, {false, errors.New("connection reset by peer"), 1}, {true, nil, 0}, {false, net.ErrClosed, 0}} {
			recorder := &hDialRecorder{}
			watch := &hAnswerWatch{m: &ConnectionManager{hDial: recorder}, this: &hDialOutbound{}, metadata: &adapter.InboundContext{}, sentAt: time.Now().Add(-hGivenUpWait)}
			watch.sent.Store(true)
			watch.answered.Store(tc.answered)
			watch.uploadEnded(tc.err)
			watch.downloadEnded(io.ErrUnexpectedEOF)
			require.Len(t, recorder.all(), tc.counted)
		}
	})
	t.Run("app said nothing", func(t *testing.T) {
		ctx, manager, recorder := hDialManager(t)
		hRunConnection(t, ctx, manager, &hDialOutbound{server: func(remote net.Conn) {
			time.Sleep(50 * time.Millisecond)
			remote.Close()
		}}, func(conn net.Conn) {
			conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			conn.Read(make([]byte, 1))
			conn.Close()
		})
		time.Sleep(100 * time.Millisecond)
		require.Empty(t, recorder.all())
	})
}

// An app that waits 5 seconds and gives up, before the 6 a silent connection takes to count, tells of the
// silent server as well (hiddify-app #3145), and once.
func TestH_DialObserverHearsAnAppThatGaveUp(t *testing.T) {
	ctx, manager, recorder := hDialManager(t)
	hRunConnection(t, ctx, manager, &hDialOutbound{server: func(remote net.Conn) {
		io.Copy(io.Discard, remote)
		remote.Close()
	}}, func(conn net.Conn) {
		conn.Write([]byte("hello"))
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		conn.Read(make([]byte, 64))
		conn.Close()
	})
	time.Sleep(hAnswerWait - 5*time.Second + 500*time.Millisecond) // past the silent count
	dials := recorder.all()
	require.Len(t, dials, 1)
	require.Equal(t, "proxy", dials[0].tag)
	require.Equal(t, "site.example", dials[0].destination)
	require.Error(t, dials[0].err)
}

// The IPv6 carry-over reports the same: answered at the first byte, over either family, and
// failed when neither family gave anything to an app that asked.
func TestH_DialObserverHearsTheIPv6CarryOver(t *testing.T) {
	run := func(t *testing.T, dialer *hIPv6TestDialer) []hDial {
		recorder := &hDialRecorder{}
		ctx := service.ContextWithDefaultRegistry(context.Background())
		manager := NewConnectionManager(ctx, log.NewNOPFactory().NewLogger("connection"))
		manager.hDial = recorder
		app, core := net.Pipe()
		closed := make(chan struct{})
		var once sync.Once
		metadata := adapter.InboundContext{
			Network:       N.NetworkTCP,
			Destination:   M.ParseSocksaddr("[2001:db8::1]:443"),
			Domain:        "example.com",
			RouteOutbound: "proxy",
		}
		go manager.hNewIPv6Connection(ctx, &hIPv6TestOutbound{dialer}, core, metadata, func(error) { once.Do(func() { close(closed) }) }, &hObservations{})
		go app.Write([]byte("hello"))
		app.SetReadDeadline(time.Now().Add(5 * time.Second))
		app.Read(make([]byte, 64))
		app.Close()
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatal("onClose not called")
		}
		return recorder.all()
	}
	t.Run("answered over IPv4", func(t *testing.T) {
		dials := run(t, &hIPv6TestDialer{v6: hPeer("hello", ""), domain: hPeer("hello", "world")})
		require.Len(t, dials, 1)
		require.NoError(t, dials[0].err)
	})
	t.Run("answered over neither", func(t *testing.T) {
		dials := run(t, &hIPv6TestDialer{v6: hPeer("hello", ""), domain: hPeer("hello", "")})
		require.Len(t, dials, 1)
		require.Equal(t, "example.com", dials[0].destination)
		require.ErrorIs(t, dials[0].err, io.EOF)
	})
}

// hIPv6TestOutbound is hIPv6TestDialer as an outbound, which the dial observer hears of.
type hIPv6TestOutbound struct{ *hIPv6TestDialer }

func (o *hIPv6TestOutbound) Type() string           { return "test" }
func (o *hIPv6TestOutbound) Tag() string            { return "proxy" }
func (o *hIPv6TestOutbound) Network() []string      { return []string{N.NetworkTCP} }
func (o *hIPv6TestOutbound) Dependencies() []string { return nil }
func (o *hIPv6TestOutbound) Status() adapter.Status { return adapter.StatusReady }
