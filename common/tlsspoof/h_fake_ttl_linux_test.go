package tlsspoof

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// fakeTTLPair is a connected TCP pair on loopback, the server side not read yet.
func fakeTTLPair(t *testing.T, network, address string) (*net.TCPConn, net.Conn) {
	t.Helper()
	listener, err := net.Listen(network, address)
	if err != nil {
		t.Skip("no ", network, " loopback: ", err)
	}
	t.Cleanup(func() { listener.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, _ := listener.Accept()
		accepted <- conn
	}()
	client, err := net.Dial(network, listener.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	server := <-accepted
	require.NotNil(t, server)
	t.Cleanup(func() { server.Close() })
	return client.(*net.TCPConn), server
}

func socketTTL(t *testing.T, conn *net.TCPConn, ipv4 bool) int {
	t.Helper()
	level, option := unix.IPPROTO_IP, unix.IP_TTL
	if !ipv4 {
		level, option = unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	}
	rawConn, err := conn.SyscallConn()
	require.NoError(t, err)
	var ttl int
	var getErr error
	require.NoError(t, rawConn.Control(func(fd uintptr) {
		ttl, getErr = unix.GetsockoptInt(int(fd), level, option)
	}))
	require.NoError(t, getErr)
	return ttl
}

// On loopback the fake is delivered at once (no hop lowers the TTL), but the server's receive
// queue holds the very page the fake was spliced from. The server reads only after WriteFakeTTL
// returned, so it reads the real bytes if and only if the page was sent by reference and then
// overwritten: the mechanism the retransmission relies on.
func testFakeTTLServerReadsReal(t *testing.T, network, address string, ipv4 bool) {
	client, server := fakeTTLPair(t, network, address)
	ttlBefore := socketTTL(t, client, ipv4)

	fake := bytes.Repeat([]byte{'F'}, 300)
	real := make([]byte, 1000)
	for i := range real {
		real[i] = byte('a' + i%26)
	}
	n, err := WriteFakeTTL(client, fake, real, 3)
	require.NoError(t, err)
	require.Equal(t, len(real), n)
	require.Equal(t, ttlBefore, socketTTL(t, client, ipv4), "the ttl is restored")

	require.NoError(t, server.SetReadDeadline(time.Now().Add(3*time.Second)))
	received := make([]byte, len(real))
	_, err = io.ReadFull(server, received)
	require.NoError(t, err)
	require.Equal(t, real, received, "the server reads the real bytes, never the fake")

	// later writes are plain
	_, err = client.Write([]byte("after"))
	require.NoError(t, err)
	after := make([]byte, 5)
	_, err = io.ReadFull(server, after)
	require.NoError(t, err)
	require.Equal(t, "after", string(after))
}

func TestH_FakeTTLServerReadsRealIPv4(t *testing.T) {
	testFakeTTLServerReadsReal(t, "tcp4", "127.0.0.1:0", true)
}

func TestH_FakeTTLServerReadsRealIPv6(t *testing.T) {
	testFakeTTLServerReadsReal(t, "tcp6", "[::1]:0", false)
}

// A first write shorter than the fake is sent whole as the (cut) fake's replacement.
func TestH_FakeTTLShortWrite(t *testing.T) {
	client, server := fakeTTLPair(t, "tcp4", "127.0.0.1:0")
	n, err := WriteFakeTTL(client, bytes.Repeat([]byte{'F'}, 300), []byte("hello"), 3)
	require.NoError(t, err)
	require.Equal(t, 5, n)
	require.NoError(t, server.SetReadDeadline(time.Now().Add(3*time.Second)))
	received := make([]byte, 5)
	_, err = io.ReadFull(server, received)
	require.NoError(t, err)
	require.Equal(t, "hello", string(received))
}

func TestH_FakeTTLNotTCP(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	_, err := WriteFakeTTL(client, []byte("fake"), []byte("real"), 3)
	require.Error(t, err)
}

// A real TLS handshake through a fake-ttl Conn, without root: the server sees the real SNI.
func TestH_FakeTTLRealTLSHandshake(t *testing.T) {
	const realSNI = "real.test"
	serverCert := generateSelfSignedCert(t, realSNI, realSNI)
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{serverCert}})
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	serverSNI := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverSNI <- "accept-error"
			return
		}
		defer conn.Close()
		tlsConn := conn.(*tls.Conn)
		// read only after the client's first write returned, so the page swap is what is read
		time.Sleep(100 * time.Millisecond)
		_ = tlsConn.SetDeadline(time.Now().Add(3 * time.Second))
		if err := tlsConn.Handshake(); err != nil {
			serverSNI <- "handshake-error:" + err.Error()
			return
		}
		serverSNI <- tlsConn.ConnectionState().ServerName
		_, _ = io.Copy(io.Discard, conn)
	}()

	raw, err := net.Dial("tcp4", listener.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { raw.Close() })
	spoof, method, err := ParseOptionsWithTTL("fake.test", MethodNameFakeTTL, 2)
	require.NoError(t, err)
	wrapped, err := NewConn(raw, method, spoof)
	require.NoError(t, err)
	tlsClient := tls.Client(wrapped, &tls.Config{ServerName: realSNI, InsecureSkipVerify: true})
	require.NoError(t, tlsClient.SetDeadline(time.Now().Add(3*time.Second)))
	require.NoError(t, tlsClient.Handshake())
	require.Equal(t, realSNI, <-serverSNI)
}

// TestH_FakeTTLLive dials a real TLS server (HIDDIFY_FAKETTL_LIVE=host:443) across the internet.
// With a TTL of 2 the fake dies on the way and the handshake, with the certificate checked, passes;
// with 64 the fake reaches the server, which reads two ClientHellos and fails the handshake: so the
// fake is really sent first, and the real bytes really replace it.
func TestH_FakeTTLLive(t *testing.T) {
	target := os.Getenv("HIDDIFY_FAKETTL_LIVE")
	if target == "" {
		t.Skip("set HIDDIFY_FAKETTL_LIVE=host:443")
	}
	host, _, err := net.SplitHostPort(target)
	require.NoError(t, err)
	handshake := func(ttl int) error {
		raw, err := net.DialTimeout("tcp4", target, 5*time.Second)
		require.NoError(t, err)
		defer raw.Close()
		spoof, method, err := ParseOptionsWithTTL("www.example.com", MethodNameFakeTTL, ttl)
		require.NoError(t, err)
		wrapped, err := NewConn(raw, method, spoof)
		require.NoError(t, err)
		client := tls.Client(wrapped, &tls.Config{ServerName: host})
		_ = client.SetDeadline(time.Now().Add(10 * time.Second))
		return client.Handshake()
	}
	require.NoError(t, handshake(2), "a fake that dies on the way leaves the real handshake")
	require.Error(t, handshake(64), "a fake that reaches the server breaks the handshake")
}
