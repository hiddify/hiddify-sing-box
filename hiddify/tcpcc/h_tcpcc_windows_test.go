package tcpcc

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func hOf(t *testing.T, conn syscall.Conn) (value int) {
	raw, err := conn.SyscallConn()
	require.NoError(t, err)
	require.NoError(t, raw.Control(func(fd uintptr) {
		value, err = windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_TCP, tcpCongestionAlgorithm)
	}))
	require.NoError(t, err)
	return value
}

func hListen(t *testing.T, algorithm, address string) net.Listener {
	config := net.ListenConfig{Control: Control(algorithm)}
	listener, err := config.Listen(context.Background(), "tcp4", address)
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	return listener
}

// A connection to the internet has BBR2, those that may stay inside the machine keep the system's.
func TestH_TCPCongestion(t *testing.T) {
	system := hOf(t, hListen(t, System, "0.0.0.0:0").(*net.TCPListener))
	probe := net.ListenConfig{Control: Control("bbr")}
	listener, err := probe.Listen(context.Background(), "tcp4", "0.0.0.0:0")
	if err != nil {
		t.Skip("this Windows has no BBR2: ", err)
	}
	defer listener.Close()
	require.Equal(t, algorithms["bbr"], hOf(t, listener.(*net.TCPListener)), "a listener that asks for it")
	for _, address := range []string{"0.0.0.0:0", ":0", "127.0.0.1:0"} {
		require.Equal(t, system, hOf(t, hListen(t, "", address).(*net.TCPListener)), address)
	}

	dial := func(algorithm, address string) (client, server int) {
		dialer := net.Dialer{Control: Control(algorithm)}
		conn, err := dialer.Dial("tcp4", address)
		require.NoError(t, err)
		defer conn.Close()
		accepted, err := listener.Accept()
		require.NoError(t, err)
		defer accepted.Close()
		return hOf(t, conn.(*net.TCPConn)), hOf(t, accepted.(*net.TCPConn))
	}
	_, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	client, server := dial("", net.JoinHostPort("127.0.0.1", port))
	require.NotEqual(t, algorithms["bbr"], client, "inside the machine")
	require.Equal(t, algorithms["bbr"], server, "accepted ones inherit their listener's")
	// what the control leaves on the socket, without a connection
	control := func(algorithm, address string) (value int) {
		dialer := net.Dialer{Timeout: 50 * time.Millisecond, Control: func(network, address string, conn syscall.RawConn) error {
			require.NoError(t, Control(algorithm)(network, address, conn))
			return conn.Control(func(fd uintptr) {
				value, _ = windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_TCP, tcpCongestionAlgorithm)
			})
		}}
		if conn, err := dialer.Dial("tcp4", address); err == nil {
			conn.Close()
		}
		return value
	}
	require.Equal(t, algorithms["bbr"], control("", "203.0.113.1:443"), "the internet")
	require.Equal(t, system, control("", "192.168.254.253:443"), "a private address")
	require.Equal(t, algorithms["bbr"], control("bbr", "192.168.254.253:443"), "asked for")
	require.Equal(t, algorithms["cubic"], control("cubic", "203.0.113.1:443"), "asked for")
}
