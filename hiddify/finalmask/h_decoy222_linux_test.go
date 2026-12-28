package finalmask

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/decoy222"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func decoyMasks(t *testing.T, mode string) *Masks {
	masks, err := Build(&option.FinalMaskOptions{TCP: []option.FinalMaskItem{{Type: "decoy222", Settings: []byte(`{"mode":"` + mode + `"}`)}}})
	require.NoError(t, err)
	return masks
}

func TestH_Decoy222Build(t *testing.T) {
	for _, mode := range []string{"chatgpt.com", "auto.chatgpt.com", "17.chatgpt.com", "swap.md5.chatgpt.com", "strict.embed.chatgpt.com", "hex.0x1603"} {
		decoyMasks(t, mode)
	}
	for _, mode := range []string{"", "auto", "0.chatgpt.com", "auto.1.2.3.4", "embed.md5.chatgpt.com"} {
		_, err := Build(&option.FinalMaskOptions{TCP: []option.FinalMaskItem{{Type: "decoy222", Settings: []byte(`{"mode":"` + mode + `"}`)}}})
		require.ErrorContains(t, err, "invalid mode", mode)
	}
}

func retransmits(t *testing.T, conn *net.TCPConn) (total uint32) {
	raw, err := conn.SyscallConn()
	require.NoError(t, err)
	require.NoError(t, raw.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		require.NoError(t, err)
		total = info.Total_retrans
	}))
	return
}

// The loopback has no hop to drop the decoy at, but the server's kernel drops a segment with a TCP
// MD5 signature it does not expect: the decoy never reaches the TLS server, which gets the real
// ClientHello from the retransmission.
func TestH_Decoy222IsLostAndTheRealHelloFollows(t *testing.T) {
	names := make(chan string, 1)
	server := httptest.NewUnstartedServer(nil)
	server.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		names <- hello.ServerName
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()
	for _, method := range []string{"hello", "swap", "hex.md5.0x1603010005010000010303"} {
		mode := method + ".md5.decoy.example"
		if method[:3] == "hex" {
			mode = method
		}
		var socket *net.TCPConn
		conn, err := decoyMasks(t, "strict."+mode).DialContext(context.Background(), "tcp", M.SocksaddrFromNet(server.Listener.Addr()), func(_ context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			conn, err := net.Dial(network, destination.String())
			if err == nil {
				socket = conn.(*net.TCPConn)
			}
			return conn, err
		}, nil)
		require.NoError(t, err)
		require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
		client := tls.Client(conn, &tls.Config{ServerName: "real.example", InsecureSkipVerify: true})
		err = client.Handshake()
		if err != nil && errIsNoMD5(err) {
			t.Skip("this kernel has no TCP_MD5SIG")
		}
		require.NoError(t, err, mode)
		require.Equal(t, "real.example", <-names)
		require.NotZero(t, retransmits(t, socket), "nothing was sent again, so no decoy was lost")
		conn.Close()
	}
}

func errIsNoMD5(err error) bool {
	fd, socketErr := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	if socketErr != nil {
		return false
	}
	defer unix.Close(fd)
	signature := &unix.TCPMD5Sig{Keylen: 1}
	signature.Addr.Family = unix.AF_INET
	return err != nil && unix.SetsockoptTCPMD5Sig(fd, unix.IPPROTO_TCP, unix.TCP_MD5SIG, signature) != nil
}

// A connection that is no socket of ours is inside another proxy: it goes on as it is.
func TestH_Decoy222BehindADetour(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	conn, err := decoyMasks(t, "strict.auto.decoy.example").DialContext(context.Background(), "tcp", M.ParseSocksaddr("192.0.2.1:443"), func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		return client, nil
	}, nil)
	require.NoError(t, err)
	defer conn.Close()
	go conn.Write([]byte("hello"))
	got := make([]byte, 5)
	_, err = io.ReadFull(server, got)
	require.NoError(t, err)
	require.Equal(t, "hello", string(got))
}

func TestH_Decoy222ProbeTTL(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	dialer := decoy222.ProbeDialer(decoy222.ContextWithProbeTTL(context.Background(), 7), net.Dialer{})
	conn, err := dialer.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	raw, err := conn.(*net.TCPConn).SyscallConn()
	require.NoError(t, err)
	var ttl int
	require.NoError(t, raw.Control(func(fd uintptr) { ttl, err = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL) }))
	require.NoError(t, err)
	require.Equal(t, 7, ttl)
}
