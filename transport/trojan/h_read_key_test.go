package trojan

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type hTestHandler struct {
	Handler
	users chan string
}

func (h hTestHandler) NewConnectionEx(ctx context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	user, _ := auth.UserFromContext[string](ctx)
	h.users <- user
}

type hTestFallback chan string

func (h hTestFallback) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	first := make([]byte, 100)
	n, _ := conn.Read(first)
	h <- string(first[:n])
}

func hServeTrojan(t *testing.T) (client net.Conn, users chan string, fallback hTestFallback) {
	users, fallback = make(chan string, 1), make(hTestFallback, 1)
	service := NewService[string](hTestHandler{users: users}, fallback, logger.NOP())
	require.NoError(t, service.UpdateUsers([]string{"anna"}, []string{"secret"}))
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })
	go service.NewConnection(context.Background(), server, M.Socksaddr{}, nil)
	return
}

func TestH_KeyInPieces(t *testing.T) {
	key := Key("secret")
	request := append(append(key[:], "\r\n\x01"...), "\x01\x7f\x00\x00\x01\x00\x50\r\n"...)
	for name, size := range map[string]int{"whole": len(request), "halves": KeyLength / 2, "bytes": 1} {
		t.Run(name, func(t *testing.T) {
			client, users, fallback := hServeTrojan(t)
			go func() {
				for rest := request; len(rest) > 0; {
					piece := min(size, len(rest))
					client.Write(rest[:piece])
					rest = rest[piece:]
				}
			}()
			select {
			case user := <-users:
				require.Equal(t, "anna", user)
			case first := <-fallback:
				t.Fatalf("passed to the fallback, after %d bytes", len(first))
			case <-time.After(5 * time.Second):
				t.Fatal("no answer")
			}
		})
	}
}

// What is no key does not wait for the rest of one.
func TestH_NoKeyGoesToTheFallbackAtOnce(t *testing.T) {
	client, _, fallback := hServeTrojan(t)
	go io.WriteString(client, "GET / HTTP/1.1\r\n\r\n")
	select {
	case first := <-fallback:
		require.Equal(t, "GET / HTTP/1.1\r\n\r\n", first)
	case <-time.After(time.Second):
		t.Fatal("it waits")
	}
}
