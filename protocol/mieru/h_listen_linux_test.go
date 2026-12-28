package mieru

import (
	"context"
	"net"
	"testing"

	"github.com/sagernet/sing-box/option"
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
