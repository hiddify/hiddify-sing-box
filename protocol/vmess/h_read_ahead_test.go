package vmess

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing/common/auth"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

const hTestUUID = "b831381d-6324-4d53-ad4f-8cda48b30811"

// hSendingService answers each connection with stream, size bytes at a time.
type hSendingService struct {
	stream []byte
	size   int
}

func (h *hSendingService) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	_, _ = io.ReadFull(conn, make([]byte, 4))
	for left := h.stream; len(left) > 0; {
		n := min(len(left), h.size)
		if _, err := conn.Write(append([]byte(nil), left[:n]...)); err != nil {
			break
		}
		left = left[n:]
	}
	_ = conn.Close()
	onClose(nil)
}

func (h *hSendingService) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

// The chunks of a download were each written to the application alone, two or three of them where Xray makes one
// write. They come together now, in every form VMess has, and the stream stays the same.
func TestH_ChunksComeTogether(t *testing.T) {
	stream := make([]byte, 1<<20)
	for i := range stream {
		stream[i] = byte(i * 7 >> 3)
	}
	for _, security := range []string{"aes-128-gcm", "chacha20-poly1305", "none"} {
		for name, options := range map[string][]vmess.ClientOption{
			"plain":                nil,
			"padding":              {vmess.ClientWithGlobalPadding()},
			"authenticated length": {vmess.ClientWithAuthenticatedLength(), vmess.ClientWithGlobalPadding()},
		} {
			t.Run(security+" "+name, func(t *testing.T) {
				handler := &hSendingService{stream: stream, size: 8000} // as Xray's server
				service := vmess.NewService[string](handler)
				require.NoError(t, service.UpdateUsers([]string{"u"}, []string{hTestUUID}, []int{0}))
				require.NoError(t, service.Start())
				defer service.Close()
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				defer listener.Close()
				go func() {
					conn, err := listener.Accept()
					if err == nil {
						_ = service.NewConnection(auth.ContextWithUser(context.Background(), ""), conn, M.Socksaddr{}, func(error) {})
					}
				}()
				client, err := vmess.NewClient(hTestUUID, security, 0, options...)
				require.NoError(t, err)
				socket, err := net.Dial("tcp", listener.Addr().String())
				require.NoError(t, err)
				defer socket.Close()
				ahead := hReadAhead(socket, nil)
				conn := hBatch(client.DialEarlyConn(ahead, M.ParseSocksaddr("192.0.2.1:80")), ahead)
				_, err = conn.Write([]byte("ping"))
				require.NoError(t, err)
				time.Sleep(100 * time.Millisecond) // the stream is there, as a fast download's is
				waiter, isWaiter := conn.(N.ReadWaiter)
				require.True(t, isWaiter)
				waiter.InitializeReadWaiter(N.ReadWaitOptions{})
				var got []byte
				buffers := 0
				for {
					buffer, err := waiter.WaitReadBuffer()
					if err != nil {
						break
					}
					got = append(got, buffer.Bytes()...)
					buffer.Release()
					buffers++
				}
				require.True(t, bytes.Equal(stream, got), "%d of %d bytes", len(got), len(stream))
				chunks := len(stream) / handler.size
				require.Less(t, buffers, chunks/2, "for %d chunks", chunks)
			})
		}
	}
}
