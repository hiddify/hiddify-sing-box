//go:build with_utls && (linux || darwin || windows)

package tls

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/finalmask"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// hWriteLog keeps what a mask writes to the socket. It passes for the socket itself.
type hWriteLog struct {
	*net.TCPConn
	access sync.Mutex
	writes [][]byte
}

func (c *hWriteLog) Write(b []byte) (int, error) {
	c.access.Lock()
	c.writes = append(c.writes, bytes.Clone(b))
	c.access.Unlock()
	return c.TCPConn.Write(b)
}

func (c *hWriteLog) Upstream() any           { return c.TCPConn }
func (c *hWriteLog) WriterReplaceable() bool { return true }

// The embed decoy is a whole ClientHello for the allowed name, in a write of its own that starts with
// it, and the server still takes the handshake for the real name.
func TestH_DecoyIsEmbeddedInTheClientHello(t *testing.T) {
	address, names := hServeTLS(t)
	for _, fingerprint := range []string{"chrome", "firefox", "safari", "ios", "edge", "randomized"} {
		t.Run(fingerprint, func(t *testing.T) {
			masks, err := finalmask.Build(&option.FinalMaskOptions{TCP: []option.FinalMaskItem{{Type: "decoy222", Settings: []byte(`{"mode":"strict.embed.decoy.example"}`)}}})
			require.NoError(t, err)
			var socket *hWriteLog
			conn, err := masks.DialContext(context.Background(), "tcp", M.SocksaddrFromNet(address), func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
				conn, err := net.Dial(network, destination.String())
				if err != nil {
					return nil, err
				}
				socket = &hWriteLog{TCPConn: conn.(*net.TCPConn)}
				return socket, nil
			}, nil)
			require.NoError(t, err)
			defer conn.Close()
			config, err := NewUTLSClient(context.Background(), log.NewNOPFactory().Logger(), "real.example", option.OutboundTLSOptions{
				Enabled: true, ServerName: "real.example", Insecure: true,
				UTLS: &option.OutboundUTLSOptions{Enabled: true, Fingerprint: fingerprint},
			})
			require.NoError(t, err)
			client, err := ClientHandshake(context.Background(), conn, config)
			require.NoError(t, err)
			_, err = client.Write([]byte("ping"))
			require.NoError(t, err)
			answer := make([]byte, 4)
			_, err = io.ReadFull(client, answer)
			require.NoError(t, err)
			require.Equal(t, "real.example", <-names)

			require.GreaterOrEqual(t, len(socket.writes), 2)
			first, second := socket.writes[0], socket.writes[1]
			require.NotContains(t, string(first), "real.example", "a whole name in the part sent first")
			require.NotContains(t, string(first), "decoy.example")
			require.Equal(t, []byte{0x16, 3, 1}, second[:3], "the second write starts with the decoy")
			require.Contains(t, string(second), "decoy.example")
		})
	}
}

func hServeTLS(t *testing.T) (net.Addr, chan string) {
	certificate, err := GenerateKeyPair(nil, nil, time.Now, "real.example")
	require.NoError(t, err)
	names := make(chan string, 1)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{*certificate}})
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if conn.(*tls.Conn).Handshake() == nil {
					names <- conn.(*tls.Conn).ConnectionState().ServerName
					io.CopyN(conn, conn, 4)
				}
			}()
		}
	}()
	return listener.Addr(), names
}
