package tcpcc

import (
	"context"
	"net"
	"syscall"
	"testing"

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

// A connection that leaves the machine has BBR2 once connected, those inside it keep the system's.
func TestH_TCPCongestion(t *testing.T) {
	system := hOf(t, hListen(t, System, "0.0.0.0:0").(*net.TCPListener))
	probe := net.ListenConfig{Control: Control("bbr")}
	listener, err := probe.Listen(context.Background(), "tcp4", "0.0.0.0:0")
	if err != nil {
		t.Skip("this Windows has no BBR2: ", err)
	}
	defer listener.Close()
	require.Equal(t, algorithms["bbr"], hOf(t, listener.(*net.TCPListener)), "a listener that asks for it")
	for _, address := range []string{"0.0.0.0:0", "127.0.0.1:0"} {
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
	addresses, err := net.InterfaceAddrs()
	require.NoError(t, err)
	for _, address := range addresses {
		ip := address.(*net.IPNet).IP
		if ip.To4() == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		outside := net.JoinHostPort(ip.String(), port)
		client, _ = dial("", outside)
		require.Equal(t, algorithms["bbr"], client)
		client, _ = dial("cubic", outside)
		require.Equal(t, algorithms["cubic"], client)
		return
	}
	t.Log("no address to dial but the loopback")
}
