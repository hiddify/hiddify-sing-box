package shadowquic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"net"
	"runtime"
	"testing"
	"time"

	quic "github.com/metacubex/jls-quic-go"
	tls "github.com/metacubex/jls-tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// hEchoHandler sends back what it gets.
type hEchoHandler struct{}

func (hEchoHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer conn.Close()
	buffer := make([]byte, 4096)
	for {
		n, err := conn.Read(buffer)
		if err != nil {
			return
		}
		if _, err = conn.Write(buffer[:n]); err != nil {
			return
		}
	}
}

func (hEchoHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer conn.Close()
	for {
		buffer := buf.NewPacket()
		from, err := conn.ReadPacket(buffer)
		if err != nil {
			buffer.Release()
			return
		}
		if err = conn.WritePacket(buffer, from); err != nil && !N.IsPacketTooBig(err) {
			return
		}
	}
}

// hEchoServer is a ShadowQUIC server that echoes, with the given idle timeout, and a client of it.
func hEchoServer(t *testing.T, idleTimeout time.Duration, zeroRTT bool) *Client {
	t.Helper()
	client, _ := hServer(t, hEchoHandler{}, idleTimeout, zeroRTT, false)
	return client
}

// hServer is a ShadowQUIC server with the given handler, and a client of it.
func hServer(t *testing.T, handler ServiceHandler, idleTimeout time.Duration, zeroRTT bool, udpOverStream bool) (*Client, *Service) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	service, err := NewService(ServiceOptions{
		Context: t.Context(),
		Logger:  log.NewNOPFactory().Logger(),
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{{Certificate: [][]byte{certificate}, PrivateKey: key}},
			NextProtos:   []string{"h3"},
			JLSConfig:    &tls.JLSConfig{Enable: true, Users: []tls.JLSUser{{Username: "user", Password: "password"}}, ServerName: "www.example.com"},
		},
		QUICConfig: &quic.Config{
			Versions:        []quic.Version{quic.Version1},
			JLSConfig:       &quic.JLSConfig{UpstreamAddr: "127.0.0.1:9"},
			MaxIdleTimeout:  idleTimeout,
			EnableDatagrams: true,
			Allow0RTT:       zeroRTT,
		},
		Handler: handler,
	})
	require.NoError(t, err)
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	require.NoError(t, service.Start(packetConn))
	client, err := NewClient(ClientOptions{
		Context:          t.Context(),
		Dialer:           N.SystemDialer,
		ServerAddress:    M.SocksaddrFromNet(packetConn.LocalAddr()),
		Username:         "user",
		Password:         "password",
		ServerName:       "www.example.com",
		NextProtos:       []string{"h3"},
		ZeroRTTHandshake: zeroRTT,
		UDPOverStream:    udpOverStream,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		client.Close()
		service.Close()
		packetConn.Close()
	})
	return client, service
}

func hEcho(t *testing.T, conn net.Conn, payload string) {
	t.Helper()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err := conn.Write([]byte(payload))
	require.NoError(t, err)
	reply := make([]byte, len(payload))
	_, err = conn.Read(reply)
	require.NoError(t, err)
	require.Equal(t, payload, string(reply))
	require.NoError(t, conn.SetDeadline(time.Time{}))
}

// A stream asked of a connection that just closed (a network change) is refused, and leaves the
// connection's lock free: every other user of the connection hung on it, also while closing.
func TestH_AcquireStreamOnClosedConnection(t *testing.T) {
	conn := &clientQUICConnection{connDone: make(chan struct{})}
	require.True(t, conn.acquireStream())
	require.True(t, conn.markClosedLocked())
	require.False(t, conn.acquireStream())
	require.True(t, conn.access.TryLock(), "the lock was kept")
}

// A quiet TCP connection outlives the idle timeout of the QUIC connection.
func TestH_QuietConnectionStaysOpen(t *testing.T) {
	client := hEchoServer(t, 5*time.Second, false) // the least a client takes from a server
	conn, err := client.DialConn(t.Context(), M.ParseSocksaddr("1.2.3.4:80"))
	require.NoError(t, err)
	defer conn.Close()
	hEcho(t, conn, "before")
	time.Sleep(7500 * time.Millisecond)
	hEcho(t, conn, "after")
}

// A packet that does not fit a QUIC datagram is dropped, as on a socket, and the session goes on:
// the router closed it on the error.
func TestH_LargePacketKeepsSession(t *testing.T) {
	client := hEchoServer(t, 30*time.Second, false)
	netConn, err := client.ListenPacket(t.Context())
	require.NoError(t, err)
	defer netConn.Close()
	conn := netConn.(N.NetPacketConn)
	destination := M.ParseSocksaddr("1.2.3.4:443")
	send := func(size int) error {
		buffer := buf.NewSize(conn.(N.FrontHeadroom).FrontHeadroom() + size)
		buffer.Resize(conn.(N.FrontHeadroom).FrontHeadroom(), 0)
		buffer.Extend(size)
		return conn.WritePacket(buffer, destination)
	}
	require.NoError(t, send(100))
	err = send(8000)
	require.Error(t, err)
	require.True(t, N.IsPacketTooBig(err), err)
	require.NoError(t, send(200))
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	for _, size := range []int{100, 200} {
		buffer := buf.NewPacket()
		_, err = conn.ReadPacket(buffer)
		require.NoError(t, err)
		require.Equal(t, size, buffer.Len())
		buffer.Release()
	}
}

// zero_rtt_handshake resumes the session of the connection before, and the server is still made to
// prove the password on it.
func TestH_ResumedConnectionIsAuthenticated(t *testing.T) {
	client := hEchoServer(t, 30*time.Second, true)
	for range 2 {
		conn, err := client.DialConn(t.Context(), M.ParseSocksaddr("1.2.3.4:80"))
		require.NoError(t, err)
		hEcho(t, conn, "hello")
		state := client.conn.quicConn.ConnectionState()
		require.Equal(t, tls.JLSAuthenticated, state.TLS.JLS.Status)
		require.True(t, state.TLS.HandshakeComplete)
		conn.Close()
		client.Close() // the next dial makes a new connection
	}
}

// Datagrams of an id that is not announced are held within a bound and in no goroutine; the ones
// that overtook the announcement reach the session.
func TestH_DatagramsBeforeTheirID(t *testing.T) {
	parent := &clientQUICConnection{connDone: make(chan struct{}), receiveIDs: make(map[uint16]*controlMessage)}
	before := runtime.NumGoroutine()
	for id := byte(1); id < 200; id++ { // of sessions that closed
		for range 40 {
			parent.handleDatagram([]byte{0, id, 'x'})
		}
	}
	require.LessOrEqual(t, runtime.NumGoroutine(), before+2)
	require.Equal(t, maxPendingPackets, parent.pending.count)
	require.Empty(t, parent.receiveIDs)

	// once they are old they make room, and are not given to a session that gets their id
	for _, held := range parent.pending.ids {
		held.since = held.since.Add(-maxPendingAge - time.Second)
	}
	parent.handleDatagram([]byte{1, 0, 'a'})
	parent.handleDatagram([]byte{1, 0, 'b'})
	require.Equal(t, 2, parent.pending.count)
	conn := &clientPacketConn{ctx: t.Context(), inputPackets: make(chan packet, 8)}
	address := M.ParseSocksaddr("1.2.3.4:53")
	parent.storeReceiveID(conn, 256, address)
	parent.handleDatagram([]byte{1, 0, 'c'})
	require.Zero(t, parent.pending.count)
	require.Len(t, conn.inputPackets, 3)
	for _, expected := range []string{"a", "b", "c"} {
		received := <-conn.inputPackets
		require.Equal(t, expected, string(received.data.Bytes()))
		require.Equal(t, address, received.address)
	}
}
