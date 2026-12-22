package dnstt

import (
	"context"
	"testing"
	"time"

	dnstt "github.com/net2share/vaydns/client"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"

	"github.com/miekg/dns"
)

// A connection made while the resolvers are still being tested waits for the first one to pass,
// instead of failing at once with "outbound is not started".
func TestH_DnsttDialWaitsForFirstResolver(t *testing.T) {
	t.Parallel()
	out := newTestOutbound(t, validOptions())
	short, cancelShort := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancelShort()
	_, err := out.DialContext(short, N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:80"))
	require.ErrorIs(t, err, context.DeadlineExceeded, "it waited for its own deadline")

	go func() {
		time.Sleep(50 * time.Millisecond)
		out.ready.set(stateReady)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, out.waitReady(ctx))
}

// A key copied with its line end still builds the tunnel server.
func TestH_DnsttPublicKeyTrimmed(t *testing.T) {
	t.Parallel()
	options := validOptions()
	options.PublicKey = testPubKey + "\n"
	options.Domain = " t.example.com\r\n"
	newTestOutbound(t, options)
	_, err := newTunnelServer(options)
	require.NoError(t, err)
}

// A tunnel whose session is gone is dropped, so the next stream builds a new one instead of
// failing on it until the core restarts.
func TestH_DnsttDeadTunnelDropped(t *testing.T) {
	t.Parallel()
	out := newTestOutbound(t, validOptions())
	out.shared.tunnel = &sharedTunnel{tunnel: &dnstt.Tunnel{}} // no session: every stream fails on it
	_, err := out.openStreamImp(context.Background())
	require.Error(t, err)
	require.Nil(t, out.shared.tunnel)
}

// When every resolver fails its test the outbound is failed, saying why, and the tests stop with
// the outbound.
func TestH_DnsttAllResolversFail(t *testing.T) {
	// no answer to the pre-test: the resolver fails at once
	addr := startLocalDNS(t, func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg)
		r.SetReply(q)
		_ = w.WriteMsg(r)
	})
	options := validOptions()
	options.Resolvers = []string{addr}
	out := newTestOutbound(t, options)

	done := make(chan struct{})
	go func() {
		out.testResolvers()
		close(done)
	}()
	require.Eventually(t, func() bool { return out.Status() == adapter.StatusFailed }, 10*time.Second, 10*time.Millisecond)
	require.ErrorContains(t, out.StatusError(), "none of the 1 resolvers passed the test")
	_, err := out.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:80"))
	require.ErrorContains(t, err, "none of the 1 resolvers passed the test")

	require.NoError(t, out.Close())
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the resolver tests go on after Close")
	}
}

// Every DNSTT connection goes to the server's one target.
func TestH_DnsttFixedTarget(t *testing.T) {
	t.Parallel()
	require.True(t, adapter.HasFixedTarget(newTestOutbound(t, validOptions())))
}
