package soar

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

// The outbound is ready before anything connects through it. It was ready only once a connection had
// opened the session, and the DNS group and the test of the proxy make none through a proxy that is
// not ready: with no app that connects by address the first name was looked up after 31 seconds
// (hiddify-app#3136).
func TestH_SoarReadyBeforeTheFirstConnection(t *testing.T) {
	t.Parallel()
	for name, pool := range map[string]bool{"smart pool": true, "resolvers as paths": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pub, priv := testKey(t)
			relay := startRelay(t, startSoarServer(t, priv, startEcho(t)))
			out := newTestOutbound(t, option.SoarOptions{
				Domain:    testZone,
				PublicKey: base64.StdEncoding.EncodeToString(pub),
				Resolvers: []string{relay},
				SmartPool: &option.SmartPoolOptions{Enabled: pool},
			})
			require.NoError(t, out.PreStart())
			require.Equal(t, adapter.StatusConnecting, out.Status())
			require.NoError(t, out.PostStart())
			require.Eventually(t, func() bool { return out.Status() == adapter.StatusReady }, 5*time.Second, 10*time.Millisecond)
			require.Equal(t, "Soar · 1 resolvers", out.DisplayType())
			echoThrough(t, out)
			require.Equal(t, "Soar · 1 resolvers", out.DisplayType(), "the pool is not a resolver of its own")

			// the server forgot the session, or it was idle: the next connection opens another one
			require.NoError(t, out.currentClient().Close())
			if pool {
				require.Equal(t, adapter.StatusReady, out.Status())
			}
		})
	}
}

// A resolver that does not bring the server's answer back does not make it ready, and closing one that
// still waits for an answer does not hang.
func TestH_SoarNotReadyWithoutAResolver(t *testing.T) {
	t.Parallel()
	pub, _ := testKey(t)
	for name, pool := range map[string]bool{"smart pool": true, "resolvers as paths": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			created, err := NewOutbound(context.Background(), nil, log.NewNOPFactory().Logger(), "soar-out", option.SoarOptions{
				Domain:    testZone,
				PublicKey: base64.StdEncoding.EncodeToString(pub),
				Resolvers: []string{startRelay(t, "127.0.0.1:1")},
				SmartPool: &option.SmartPoolOptions{Enabled: pool},
			})
			require.NoError(t, err)
			out := created.(*Outbound)
			require.NoError(t, out.PreStart())
			require.NoError(t, out.PostStart())
			require.Never(t, func() bool { return out.Status() == adapter.StatusReady }, time.Second, 50*time.Millisecond)
			start := time.Now()
			require.NoError(t, out.Close())
			require.Less(t, time.Since(start), time.Second)
			require.Equal(t, adapter.StatusConnecting, out.Status())
		})
	}
}
