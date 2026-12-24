package xhttp

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// hSinkHandler keeps what each connection sent until its end.
type hSinkHandler struct {
	received chan []byte
}

func (h *hSinkHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	go func() {
		defer conn.Close()
		content, _ := io.ReadAll(conn)
		h.received <- content
	}()
}

// The last write before a close arrives, and a read that waits is let go.
func TestH_PacketUpDeliversWhatWasWrittenBeforeClose(t *testing.T) {
	for _, alpn := range []string{"h2", "http/1.1"} {
		t.Run(alpn, func(t *testing.T) {
			options := hOptions(t, `{"mode":"packet-up",`+hBase+`}`)
			serverTLS, clientTLS := hNewTLSPair(t, []string{alpn})
			handler := &hSinkHandler{received: make(chan []byte, 1)}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			server, err := NewServer(ctx, logger.NOP(), options, serverTLS, handler)
			require.NoError(t, err)
			defer server.Close()
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			go server.Serve(listener)
			transport, err := NewClient(ctx, &hFarDialer{N.SystemDialer, 5 * time.Millisecond}, M.SocksaddrFromNet(listener.Addr()), options, clientTLS)
			require.NoError(t, err)
			defer transport.Close()
			payload := bytes.Repeat([]byte("hiddify!"), 5000)
			for range 10 {
				conn, err := transport.DialContext(ctx)
				require.NoError(t, err)
				read := make(chan error, 1)
				go func() {
					_, err := conn.Read(make([]byte, 1))
					read <- err
				}()
				_, err = conn.Write(payload[:100])
				require.NoError(t, err)
				time.Sleep(20 * time.Millisecond) // the server has the connection
				_, err = conn.Write(payload)
				require.NoError(t, err)
				require.NoError(t, conn.Close())
				select {
				case err = <-read:
					require.Error(t, err)
				case <-time.After(time.Second):
					t.Fatal("the read still waits")
				}
				select {
				case content := <-handler.received:
					require.Len(t, content, 100+len(payload))
				case <-time.After(3 * time.Second):
					t.Fatal("the server still has the connection")
				}
			}
		})
	}
}
