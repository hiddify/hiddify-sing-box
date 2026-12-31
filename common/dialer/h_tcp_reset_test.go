//go:build linux

package dialer

import (
	"context"
	"net"
	"testing"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

func hResetOptions(settings string) option.DialerOptions {
	return option.DialerOptions{FinalMask: &option.FinalMaskOptions{TCP: []option.FinalMaskItem{{Type: "tcp-reset", Settings: []byte(settings)}}}}
}

// The socket is opened by the default dialer, which has to know of the mask: a server on the loopback can
// not be reached this way, so strict fails, and without it the connection is a usual one.
func TestH_TCPResetReachesTheDialer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	for settings, works := range map[string]bool{`{}`: true, `{"strict":true}`: false} {
		dialer, err := NewWithOptions(Options{Context: context.Background(), Options: hResetOptions(settings)})
		require.NoError(t, err)
		conn, err := dialer.DialContext(context.Background(), "tcp", M.SocksaddrFromNet(listener.Addr()))
		if works {
			require.NoError(t, err)
			conn.Close()
		} else {
			require.ErrorContains(t, err, "tcp-reset")
		}
		conn, err = dialer.DialContext(context.Background(), "udp", M.SocksaddrFromNet(listener.Addr()))
		require.NoError(t, err)
		conn.Close()
	}
}

func TestH_TCPResetConflicts(t *testing.T) {
	for name, change := range map[string]func(*option.DialerOptions){
		"TCP Fast Open":  func(o *option.DialerOptions) { o.TCPFastOpen = true },
		"tcp_multi_path": func(o *option.DialerOptions) { o.TCPMultiPath = true },
		"netns":          func(o *option.DialerOptions) { o.NetNs = "other" },
	} {
		options := hResetOptions(`{}`)
		change(&options)
		_, err := NewWithOptions(Options{Context: context.Background(), Options: options})
		require.ErrorContains(t, err, name)
	}
}
