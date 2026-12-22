package trusttunnel

import (
	"context"
	"io"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

// The network manager finds the outbound's reset on a network change: the shared session of the
// old network is dropped, and the next connection opens a new one. The method had an older
// signature, so it was never called.
func TestH_TrustTunnelInterfaceUpdated(t *testing.T) {
	t.Parallel()
	fixture := startTrustTunnelInbound(t)
	out := fixture.outbound(t, "alice", "secret")
	echo := func() io.ReadWriteCloser {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("example.com:80"))
		require.NoError(t, err)
		require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
		_, err = conn.Write([]byte("hello"))
		require.NoError(t, err)
		_, err = io.ReadFull(conn, make([]byte, 5))
		require.NoError(t, err)
		return conn
	}
	old := echo()
	defer old.Close()

	listener, isListener := out.(adapter.InterfaceUpdateListener)
	require.True(t, isListener, "the network manager does not find InterfaceUpdated")
	listener.InterfaceUpdated(context.Background())
	runWithTimeout(t, func() error {
		_, err := old.Read(make([]byte, 1))
		require.Error(t, err, "the session of the old network is still open")
		require.NotErrorIs(t, err, os.ErrDeadlineExceeded, "the session of the old network is still open")
		return nil
	})
	require.NoError(t, echo().Close())
}
