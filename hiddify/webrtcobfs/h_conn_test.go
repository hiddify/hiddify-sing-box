package webrtcobfs

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// lineConn passes the packets it reads through filter, which may delay, drop or repeat them.
type lineConn struct {
	net.PacketConn
	send func(conn net.PacketConn, p []byte, addr net.Addr)
}

func (c *lineConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.send(c.PacketConn, bytes.Clone(p), addr)
	return len(p), nil
}

func listen(t *testing.T) net.PacketConn {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	return conn
}

func echoServer(t *testing.T, conn net.PacketConn, password string) *Server {
	server := NewServer(conn, password)
	t.Cleanup(func() { server.Close() })
	go func() {
		p := make([]byte, 4096)
		for {
			n, addr, err := server.ReadFrom(p)
			if err != nil {
				return
			}
			server.WriteTo(p[:n], addr)
		}
	}()
	return server
}

func exchange(t *testing.T, client net.PacketConn, server net.Addr, size int) {
	t.Helper()
	sent := make([]byte, size)
	rand.Read(sent)
	_, err := client.WriteTo(sent, server)
	require.NoError(t, err)
	client.SetReadDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, 4096)
	n, _, err := client.ReadFrom(got)
	require.NoError(t, err)
	require.Equal(t, sent, got[:n])
}

func TestH_RoundTrip(t *testing.T) {
	for _, reading := range []bool{false, true} { // QUIC reads before it writes: mihomo#3735
		socket := listen(t)
		echoServer(t, socket, "secret")
		client := NewClient(listen(t), "secret")
		if !reading {
			for _, size := range []int{1, 100, 249, 640, 641, 1252, 1452} {
				exchange(t, client, socket.LocalAddr(), size)
			}
			continue
		}
		got := make(chan []byte, 1)
		go func() {
			p := make([]byte, 2048)
			n, _, _ := client.ReadFrom(p)
			got <- p[:n]
		}()
		time.Sleep(50 * time.Millisecond)
		_, err := client.WriteTo([]byte("hello"), socket.LocalAddr())
		require.NoError(t, err)
		select {
		case p := <-got:
			require.Equal(t, "hello", string(p))
		case <-time.After(3 * time.Second):
			t.Fatal("no answer")
		}
	}
}

// Where an answer takes longer than the first packets wait for it, they go out again, and the handshake ends all
// the same.
func TestH_SlowLine(t *testing.T) {
	t.Parallel()
	slow := func(conn net.PacketConn, p []byte, addr net.Addr) {
		time.AfterFunc(400*time.Millisecond, func() { conn.WriteTo(p, addr) })
	}
	socket := listen(t)
	echoServer(t, &lineConn{socket, slow}, "secret")
	exchange(t, NewClient(&lineConn{listen(t), slow}, "secret"), socket.LocalAddr(), 1252)
}

// Each packet of the handshake may be lost once, on either side, or come twice.
func TestH_LostAndRepeatedPackets(t *testing.T) {
	t.Parallel()
	for lost := range 5 {
		for side := range 2 {
			var clientSent, serverSent atomic.Int32
			line := func(count *atomic.Int32, lossy bool) func(conn net.PacketConn, p []byte, addr net.Addr) {
				return func(conn net.PacketConn, p []byte, addr net.Addr) {
					if int(count.Add(1)) == lost+1 && lossy {
						return
					}
					conn.WriteTo(p, addr)
					if p[0] < 64 {
						conn.WriteTo(p, addr)
					}
				}
			}
			socket := listen(t)
			echoServer(t, &lineConn{socket, line(&serverSent, side == 0)}, "secret")
			client := NewClient(&lineConn{listen(t), line(&clientSent, side == 1)}, "secret")
			_, err := client.WriteTo([]byte("first"), socket.LocalAddr())
			require.NoError(t, err)
			// this one may be the lost packet
			for range 2 {
				client.WriteTo([]byte("second"), socket.LocalAddr())
			}
			client.SetReadDeadline(time.Now().Add(3 * time.Second))
			p := make([]byte, 100)
			_, _, err = client.ReadFrom(p)
			require.NoError(t, err)
		}
	}
}

// A server says nothing to who does not know the password, and one that recorded a client's request gets no
// session of it.
func TestH_SilentWithoutThePassword(t *testing.T) {
	t.Parallel()
	socket := listen(t)
	server := echoServer(t, socket, "secret")
	probe := listen(t)
	wrong, _ := buildSTUNBindingRequest("a:b", DeriveSTUNSecret("other"), 1, 1)
	none, _ := buildSTUNBindingRequest("", "", 1, 1)
	for _, packet := range [][]byte{wrong, none, newClientHandshake().resend(), bytes.Repeat([]byte{0xC0}, 1200), {0x80}, {}} {
		probe.WriteTo(packet, socket.LocalAddr())
	}
	probe.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	_, _, err := probe.ReadFrom(make([]byte, 100))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.Zero(t, server.count.Load())

	var recorded []byte
	client := NewClient(&lineConn{listen(t), func(conn net.PacketConn, p []byte, addr net.Addr) {
		if isSTUNPacket(p) {
			recorded = p
		}
		conn.WriteTo(p, addr)
	}}, "secret")
	exchange(t, client, socket.LocalAddr(), 10)
	probe.WriteTo(recorded, socket.LocalAddr())
	time.Sleep(50 * time.Millisecond)
	exchange(t, client, socket.LocalAddr(), 10)

	server.forget(time.Now().Add(time.Minute)) // the probe did not go on
	require.EqualValues(t, 1, server.count.Load())
	server.forget(time.Now().Add(time.Hour))
	require.Zero(t, server.count.Load())
}

func TestH_WrongPasswordAndClose(t *testing.T) {
	t.Parallel()
	socket := listen(t)
	echoServer(t, socket, "secret")
	_, err := NewClient(listen(t), "other").WriteTo([]byte("x"), socket.LocalAddr())
	require.ErrorContains(t, err, "password")
	client := NewClient(listen(t), "other")
	time.AfterFunc(100*time.Millisecond, func() { client.Close() })
	start := time.Now()
	_, err = client.WriteTo([]byte("x"), socket.LocalAddr())
	require.True(t, errors.Is(err, net.ErrClosed), err)
	require.Less(t, time.Since(start), time.Second)
}

// A client that starts anew from the same port gets a new session.
func TestH_NewClientFromTheSamePort(t *testing.T) {
	t.Parallel()
	socket := listen(t)
	echoServer(t, socket, "secret")
	conn := listen(t)
	for range 2 {
		exchange(t, NewClient(conn, "secret"), socket.LocalAddr(), 700)
	}
}

// Nothing is mixed up or lost at speed: 20000 packets of two pieces make the ID of the pieces go round 78 times.
func TestH_ManyPackets(t *testing.T) {
	var sender, receiver rtpState
	sender.init()
	receiver.init()
	block := make([]byte, 56)
	rand.Read(block)
	client, err := deriveSRTPKeyPair(block, true)
	require.NoError(t, err)
	server, err := deriveSRTPKeyPair(block, false)
	require.NoError(t, err)
	var received, wrong, count int
	p := make([]byte, 2048)
	line := &lineConn{send: func(_ net.PacketConn, packet []byte, _ net.Addr) {
		if count++; count%50 == 0 {
			return
		}
		n, _ := unwrapRTP(p, packet, server.rx, &receiver.fragReasm, time.Now().UnixNano())
		if n > 0 {
			received++
			if !bytes.Equal(p[:n], bytes.Repeat(p[:1], n)) {
				wrong++
			}
		}
	}}
	out := newSender(line)
	for i := range 20000 {
		require.NoError(t, writeMedia(out, nil, bytes.Repeat([]byte{byte(i * 7)}, 1252), &sender, client.tx))
	}
	require.Zero(t, wrong)
	require.Greater(t, received, 19000)
}

func TestH_GarbageIsNoPanic(t *testing.T) {
	client, server := newClientHandshake(), &serverHandshake{}
	var mutex sync.Mutex
	flights := [][]byte{client.resend()}
	for range 3 {
		answer, _ := server.handle("a", flights[len(flights)-1])
		flights = append(flights, answer)
		answer, _ = client.handle(answer)
		if answer != nil {
			flights = append(flights, answer)
		}
	}
	require.NotNil(t, client.keys)
	stun, _ := buildSTUNBindingRequest("a:b", "s", 1, 1)
	flights = append(flights, stun)
	mutex.Lock()
	defer mutex.Unlock()
	for i := range 200000 {
		packet := bytes.Clone(flights[i%len(flights)])
		var random [6]byte
		rand.Read(random[:])
		for j := range 1 + int(random[0])%2 {
			packet[(int(random[1+j])<<8|int(random[3+j]))%len(packet)] = random[5]
		}
		packet = packet[:len(packet)-int(random[4])%len(packet)/8]
		parseSTUN(packet)
		newClientHandshake().handle(packet)
		if i%200 == 0 {
			(&serverHandshake{}).handle("a", packet)
		}
		server.handle("a", packet)
		client.handle(packet)
	}
}

func BenchmarkWrite(b *testing.B) {
	var media rtpState
	media.init()
	keys, _ := deriveSRTPKeyPair(make([]byte, 56), true)
	line := &lineConn{}
	line.send = func(net.PacketConn, []byte, net.Addr) {}
	out := newSender(line)
	p := make([]byte, 1252)
	b.SetBytes(1252)
	b.ReportAllocs()
	for b.Loop() {
		writeMedia(out, nil, p, &media, keys.tx)
	}
}
