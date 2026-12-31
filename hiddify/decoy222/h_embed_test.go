//go:build unix || windows

package decoy222

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/metacubex/utls"
)

// A ClientHello that gets no answer goes out again on a new connection, with a TTL that works.
func TestH_EmbedSendsTheHelloAgain(t *testing.T) {
	for _, spec := range []string{"embed.decoy.example", "embed.1.decoy.example"} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		decoy := ClientHello("decoy.example", utls.HelloChrome_Auto, 0)
		hello := append(append([]byte{0x16, 3, 1, 0, 20}, make([]byte, 20)...), decoy...)
		alert := []byte{0x15, 3, 3, 0, 2, 2, 40}
		var accepted atomic.Int32
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				first := accepted.Add(1) == 1
				go func() {
					defer conn.Close()
					got := make([]byte, len(hello))
					if _, err := io.ReadFull(conn, got); err != nil || first || !bytes.Equal(got, hello) {
						return
					}
					conn.Write(alert)
					io.Copy(io.Discard, conn)
				}()
			}
		}()
		dial := func(context.Context) (net.Conn, error) { return net.Dial("tcp", listener.Addr().String()) }
		raw, err := dial(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		option, ok := Parse(spec)
		if !ok {
			t.Fatal("parse ", spec)
		}
		conn, err := NewEmbedConn(context.Background(), raw, option, dial)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.(EmbedTarget).SetDecoy(decoy)
		if _, err := conn.Write(hello); err != nil {
			t.Fatal(err)
		}
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		answer := make([]byte, 64)
		n, err := conn.Read(answer)
		if again := spec == "embed.decoy.example"; again != bytes.Equal(answer[:n], alert) {
			t.Fatalf("%s: got % x, %v", spec, answer[:n], err)
		}
	}
}
