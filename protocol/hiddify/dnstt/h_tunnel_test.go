package dnstt

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	dnstt "github.com/net2share/vaydns/client"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/stretchr/testify/require"
)

// hTunnel is a tunnel without a server.
type hTunnel struct {
	resolvers int
	closed    atomic.Int32
	failing   atomic.Bool
	opened    atomic.Int32
}

func (t *hTunnel) Dial(context.Context) (net.Conn, error) {
	if t.failing.Load() {
		return nil, errors.New("the session closed")
	}
	t.opened.Add(1)
	near, far := net.Pipe()
	_ = far.Close()
	return near, nil
}

func (t *hTunnel) Close() error {
	t.closed.Add(1)
	return nil
}

// hTunnelOutbound is a ready outbound whose tunnels are hTunnels, sent to made as they are made;
// each is only finished once wait lets it (nil: at once).
func hTunnelOutbound(t *testing.T, wait chan struct{}) (*Outbound, chan *hTunnel, chan struct{}) {
	options := validOptions()
	options.SmartPool = &option.SmartPoolOptions{} // the tunnels alone
	out := newTestOutbound(t, options)
	made, started := make(chan *hTunnel, 16), make(chan struct{}, 16)
	out.newTunnel = func(resolvers []dnstt.Resolver) (dnsTunnel, error) {
		started <- struct{}{}
		if wait != nil {
			<-wait
		}
		tunnel := &hTunnel{resolvers: len(resolvers)}
		made <- tunnel
		return tunnel, nil
	}
	out.resolvers = []dnstt.Resolver{{ResolverType: dnstt.ResolverTypeUDP, ResolverAddr: "127.0.0.1:1"}}
	out.tunnels = []*tunnelSlot{nil}
	out.ready.set(stateReady)
	return out, made, started
}

func hSoon(t *testing.T, what string, run func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		run()
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal(what, " waited")
	}
}

// A tunnel that could not be set up is closed: its workers and its polling went on for good, three
// tunnels for each connection to a server that does not answer.
func TestH_DnsttFailedTunnelLeavesNothing(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer silent.Close()
	options := validOptions()
	handshakeTimeout := badoption.Duration(200 * time.Millisecond)
	options.HandshakeTimeout = &handshakeTimeout
	out := newTestOutbound(t, options)
	before := runtime.NumGoroutine()
	for range 3 {
		_, err = out.createDnsttTunnel([]dnstt.Resolver{{ResolverType: dnstt.ResolverTypeUDP, ResolverAddr: silent.LocalAddr().String()}})
		require.ErrorContains(t, err, "failed to connect the tunnel")
	}
	// each has a hundred workers
	require.Eventually(t, func() bool { return runtime.NumGoroutine() < before+50 }, 10*time.Second, 50*time.Millisecond, "the workers of the failed tunnels go on")
}

// The connections share one attempt to make the tunnel, each waits for as long as its own context
// lives, and the display type does not wait for any of it.
func TestH_DnsttConnectionsShareOneAttempt(t *testing.T) {
	wait := make(chan struct{})
	out, made, started := hTunnelOutbound(t, wait)
	type result struct {
		conn net.Conn
		err  error
	}
	results := make(chan result, 3)
	for range 3 {
		go func() {
			conn, err := out.OpenStream(context.Background())
			results <- result{conn, err}
		}()
	}
	<-started
	short, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	hSoon(t, "a connection whose time was up", func() {
		_, err := out.OpenStream(short)
		require.ErrorIs(t, err, context.DeadlineExceeded)
	})
	hSoon(t, "the display type", func() {
		require.Equal(t, "DNSTT · 1 resolvers", adapter.DisplayType(out))
	})
	close(wait)
	for range 3 {
		opened := <-results
		require.NoError(t, opened.err)
		defer opened.conn.Close()
	}
	require.Empty(t, started, "one attempt")
	tunnel := <-made
	require.EqualValues(t, 3, tunnel.opened.Load())
	require.Zero(t, tunnel.closed.Load())
}

// A resolver that passes its test gives new connections a tunnel that uses it too, and does not cut
// the ones open on the tunnel before, which closes with the last of them.
func TestH_DnsttNewResolverKeepsStreams(t *testing.T) {
	out, made, _ := hTunnelOutbound(t, nil)
	first, err := out.OpenStream(context.Background())
	require.NoError(t, err)
	second, err := out.OpenStream(context.Background())
	require.NoError(t, err)
	before := <-made
	out.addResolver(dnstt.Resolver{ResolverType: dnstt.ResolverTypeUDP, ResolverAddr: "127.0.0.1:2"})
	require.Zero(t, before.closed.Load())

	third, err := out.OpenStream(context.Background())
	require.NoError(t, err)
	defer third.Close()
	after := <-made
	require.Equal(t, 2, after.resolvers)

	require.NoError(t, first.Close())
	_ = first.Close() // counted once
	require.Zero(t, before.closed.Load(), "a connection is still open on it")
	require.NoError(t, second.Close())
	require.EqualValues(t, 1, before.closed.Load())
	require.Zero(t, after.closed.Load())
}

// A resolver added while the tunnel is being made: its waiters get it, the next connection a new one.
func TestH_DnsttNewResolverDuringAttempt(t *testing.T) {
	wait := make(chan struct{})
	out, made, started := hTunnelOutbound(t, wait)
	opened := make(chan net.Conn, 1)
	go func() {
		conn, _ := out.OpenStream(context.Background())
		opened <- conn
	}()
	<-started
	out.addResolver(dnstt.Resolver{ResolverType: dnstt.ResolverTypeUDP, ResolverAddr: "127.0.0.1:2"})
	close(wait)
	conn := <-opened
	require.NotNil(t, conn)
	require.Equal(t, 1, (<-made).resolvers)
	next, err := out.OpenStream(context.Background())
	require.NoError(t, err)
	defer next.Close()
	require.Equal(t, 2, (<-made).resolvers)
	conn.Close()
	require.Empty(t, out.shared.attempt)
	require.Len(t, out.live, 1)
}

// Close closes the tunnel in use (the shared one was left open, polling its server for good) and,
// without waiting for it, the one being made; nothing is made after it.
func TestH_DnsttCloseClosesTunnels(t *testing.T) {
	out, made, _ := hTunnelOutbound(t, nil)
	conn, err := out.OpenStream(context.Background())
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, out.Close())
	require.EqualValues(t, 1, (<-made).closed.Load())

	wait := make(chan struct{})
	out, made, started := hTunnelOutbound(t, wait)
	failed := make(chan error, 1)
	go func() {
		_, err := out.OpenStream(context.Background())
		failed <- err
	}()
	<-started
	hSoon(t, "the close", func() { require.NoError(t, out.Close()) })
	hSoon(t, "the connection", func() { require.ErrorIs(t, <-failed, net.ErrClosed) })
	close(wait)
	late := <-made
	require.Eventually(t, func() bool { return late.closed.Load() == 1 }, 5*time.Second, time.Millisecond, "a tunnel made after the close stays open")
	_, err = out.OpenStream(context.Background())
	require.ErrorIs(t, err, net.ErrClosed)
	_, err = out.OpenStreamSingleResolver(context.Background())
	require.ErrorIs(t, err, net.ErrClosed)
	_, err = out.createDnsttTunnel(nil)
	require.ErrorIs(t, err, net.ErrClosed)
	require.Empty(t, started)
}

// With single_resolver each resolver has its tunnel, kept when a stream fails on it: it connects again
// by itself, and the streams it has go on.
func TestH_DnsttSingleResolverTunnel(t *testing.T) {
	out, made, _ := hTunnelOutbound(t, nil)
	for range 2 {
		conn, err := out.OpenStreamSingleResolver(context.Background())
		require.NoError(t, err)
		defer conn.Close()
	}
	tunnel := <-made
	require.Empty(t, made)
	tunnel.failing.Store(true)
	_, err := out.OpenStreamSingleResolver(context.Background())
	require.Error(t, err)
	require.Zero(t, tunnel.closed.Load())
	tunnel.failing.Store(false)
	conn, err := out.OpenStreamSingleResolver(context.Background())
	require.NoError(t, err)
	defer conn.Close()
	require.Empty(t, made)
}
