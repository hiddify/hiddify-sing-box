package transport

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// hStartDoH starts a DoH server over HTTP/2 and counts its connections. It leaves the names that start
// with "silent" without an answer, answers "late" ones after a second and the others at once, but
// nothing on its first connection once mute is set.
func hStartDoH(t *testing.T) (transport *HTTPSTransport, connections *atomic.Int32, mute *atomic.Bool) {
	t.Helper()
	connections, mute = new(atomic.Int32), new(atomic.Bool)
	type connectionKey struct{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		message := new(mDNS.Msg)
		if message.Unpack(body) != nil {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		name := message.Question[0].Name
		switch {
		case strings.HasPrefix(name, "silent"), mute.Load() && request.Context().Value(connectionKey{}) == int32(1):
			<-request.Context().Done()
			return
		case strings.HasPrefix(name, "late"):
			time.Sleep(time.Second)
		}
		response, _ := hReply("5.5.5.5")(request.Context(), message)
		raw, _ := response.Pack()
		writer.Header().Set("Content-Type", MimeType)
		writer.Write(raw)
	}))
	server.EnableHTTP2 = true
	server.Config.ConnContext = func(ctx context.Context, _ net.Conn) context.Context {
		return context.WithValue(ctx, connectionKey{}, connections.Add(1))
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	logger := log.NewNOPFactory().Logger()
	tlsConfig, err := tls.NewClientWithOptions(tls.ClientOptions{Context: context.Background(), Logger: logger, ServerAddress: "127.0.0.1", Options: option.OutboundTLSOptions{Enabled: true, Insecure: true}})
	require.NoError(t, err)
	tlsConfig.SetNextProtos([]string{"h2", "http/1.1"})
	address := server.Listener.Addr().String()
	transport = NewHTTPSRaw(dns.NewTransportAdapter(C.DNSTypeHTTPS, "doh", nil), logger, N.SystemDialer, &url.URL{Scheme: "https", Host: address, Path: "/dns-query"}, http.Header{}, M.ParseSocksaddr(address), tlsConfig)
	t.Cleanup(transport.Reset)
	return
}

func hAskDoH(transport *HTTPSTransport, name string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_, err := transport.Exchange(ctx, new(mDNS.Msg).SetQuestion(name, mDNS.TypeA))
	return err
}

// A query that runs out of time does not close the connection while it answers other queries: the ones
// under way failed with it, and each lookup after them began with another TLS handshake. Through a slow
// tunnel no handshake was over before the next query ran out of time (hiddify-app#3136).
func TestH_HTTPSTimeoutKeepsAConnectionThatAnswers(t *testing.T) {
	t.Parallel()
	transport, connections, _ := hStartDoH(t)
	require.NoError(t, hAskDoH(transport, "first.example.", 5*time.Second))
	silent, late := make(chan error, 1), make(chan error, 1)
	go func() { silent <- hAskDoH(transport, "silent.example.", 600*time.Millisecond) }()
	time.Sleep(200 * time.Millisecond)
	go func() { late <- hAskDoH(transport, "late.example.", 5*time.Second) }()
	require.NoError(t, hAskDoH(transport, "second.example.", 5*time.Second))
	require.ErrorIs(t, <-silent, context.DeadlineExceeded)
	require.NoError(t, <-late, "the query under way was interrupted")
	require.NoError(t, hAskDoH(transport, "third.example.", 5*time.Second))
	require.EqualValues(t, 1, connections.Load())
}

// A connection that answers nothing any more is still given up with the first query that runs out of
// time, and the next one opens another.
func TestH_HTTPSTimeoutReplacesASilentConnection(t *testing.T) {
	t.Parallel()
	transport, connections, mute := hStartDoH(t)
	require.NoError(t, hAskDoH(transport, "first.example.", 5*time.Second))
	mute.Store(true)
	require.ErrorIs(t, hAskDoH(transport, "second.example.", 300*time.Millisecond), context.DeadlineExceeded)
	require.NoError(t, hAskDoH(transport, "third.example.", 5*time.Second))
	require.EqualValues(t, 2, connections.Load())
}
