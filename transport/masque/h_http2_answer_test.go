package masque

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

// An HTTP/2 server that takes the connection and stays silent, before TLS or after it, fails the
// connect after answerTimeout.
func TestH_HTTP2ConnectGivesUpOnSilentServer(t *testing.T) {
	original := answerTimeout
	answerTimeout = 300 * time.Millisecond
	t.Cleanup(func() { answerTimeout = original })
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	silent := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	silent.EnableHTTP2 = true
	silent.StartTLS()
	defer silent.Close()
	defer silent.CloseClientConnections() // first, or Close waits for them after a failure
	for _, endpoint := range []net.Addr{listener.Addr(), silent.Listener.Addr()} {
		done := make(chan error, 1)
		go func() {
			_, _, _, _, err := ConnectTunnel(t.Context(), N.SystemDialer, hClientTLS(t), DefaultQuicConfig(0, 0), DefaultConnectURI, endpoint.(*net.TCPAddr), true)
			done <- err
		}()
		select {
		case err = <-done:
			require.ErrorContains(t, err, "no answer to CONNECT-IP")
		case <-time.After(5 * time.Second):
			t.Error("the connect still waits for a silent server")
		}
	}
}
