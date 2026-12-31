//go:build linux

package tcpreset

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/decoy222"
	"github.com/sagernet/sing-box/log"

	"github.com/stretchr/testify/require"
)

// HIDDIFY_TCP_RESET=host:port of a TLS server on the internet, at least four hops away.
func TestH_Live(t *testing.T) {
	server := os.Getenv("HIDDIFY_TCP_RESET")
	if server == "" {
		t.Skip("HIDDIFY_TCP_RESET is not set")
	}
	host, _, err := net.SplitHostPort(server)
	require.NoError(t, err)
	address, err := net.ResolveTCPAddr("tcp4", server)
	require.NoError(t, err)
	factory, err := log.New(log.Options{DefaultWriter: os.Stderr})
	require.NoError(t, err)
	require.NoError(t, factory.Start())
	methods := []string{MethodTTL}
	if os.Getenv("HIDDIFY_TCP_RESET_SEQ") != "" {
		methods = append(methods, MethodSeq) // many servers do not take it
	}
	for _, method := range methods {
		t.Run(method, func(t *testing.T) {
			ctx := decoy222.ContextWithLogger(context.Background(), factory.Logger())
			options := &Options{Method: method, Strict: true, KeepAlive: 5 * time.Second}
			start := time.Now()
			conn, err := options.DialContext(ctx, net.Dialer{}, "tcp", address.String())
			require.NoError(t, err)
			defer conn.Close()
			t.Log("connected in ", time.Since(start))
			conn.SetDeadline(time.Now().Add(10 * time.Second))
			client := tls.Client(conn, &tls.Config{ServerName: host})
			require.NoError(t, client.Handshake())
			_, err = client.Write([]byte("HEAD / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"))
			require.NoError(t, err)
			answer := make([]byte, 12)
			_, err = client.Read(answer)
			require.NoError(t, err)
			require.Contains(t, string(answer), "HTTP/1.1")
		})
	}
}
