package mieru

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	mieruserver "github.com/enfein/mieru/v3/apis/server"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// mieru opens its listener itself: it must have the congestion control of the config, as those of the other inbounds.
func TestH_MieruListenerCongestion(t *testing.T) {
	config, _, err := buildMieruServerConfig(context.Background(), option.MieruInboundOptions{
		ListenOptions: option.ListenOptions{TCPCongestion: "reno"},
		PortBindings:  []option.MieruPortBinding{{Protocol: "TCP", Port: 1}},
		Users:         []option.MieruUser{{Name: "a", Password: "b"}},
	})
	require.NoError(t, err)
	require.NotNil(t, config.StreamListenerFactory)
	listener, err := config.StreamListenerFactory.Listen(context.Background(), "tcp", "0.0.0.0:0")
	require.NoError(t, err)
	defer listener.Close()
	raw, err := listener.(*net.TCPListener).SyscallConn()
	require.NoError(t, err)
	require.NoError(t, raw.Control(func(fd uintptr) {
		name, err := unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION)
		require.NoError(t, err)
		require.Equal(t, "reno", name)
	}))
}

// A mieru inbound listens where the config says, and nowhere else.
func TestH_MieruListenAddress(t *testing.T) {
	for listen, reachable := range map[string]bool{"127.0.0.1": false, "::": true, "": true} {
		port := freePort(t) // of its own: a stopped server lets go of its port a little later
		options := option.MieruInboundOptions{
			PortBindings: []option.MieruPortBinding{{Protocol: "TCP", Port: port}},
			Users:        []option.MieruUser{{Name: "a", Password: "b"}},
		}
		if listen != "" {
			options.Listen = common.Ptr(badoption.Addr(netip.MustParseAddr(listen)))
		}
		config, _, err := buildMieruServerConfig(context.Background(), options)
		require.NoError(t, err)
		server := mieruserver.NewServer()
		require.NoError(t, server.Store(config))
		require.NoError(t, server.Start())
		require.NoError(t, dialPort("127.0.0.1", port), listen)
		require.Equal(t, reachable, dialPort("127.0.0.2", port) == nil, listen)
		require.NoError(t, server.Stop())
	}
}

func freePort(t *testing.T) uint16 {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	return uint16(listener.Addr().(*net.TCPAddr).Port)
}

// dialPort waits a little for the listener, which opens in the background.
func dialPort(host string, port uint16) (err error) {
	for range 20 {
		var conn net.Conn
		conn, err = net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
		if err == nil {
			return conn.Close()
		}
		time.Sleep(10 * time.Millisecond)
	}
	return err
}
