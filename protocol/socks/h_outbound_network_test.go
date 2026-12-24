package socks

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestH_SOCKS4ReportsNoUDP(t *testing.T) {
	uot := &option.UDPOverTCPOptions{Enabled: true}
	for _, test := range []struct {
		version string
		uot     *option.UDPOverTCPOptions
		udp     bool
	}{{"", nil, true}, {"5", nil, true}, {"4", nil, false}, {"4a", nil, false}, {"4", uot, false}, {"4a", uot, true}} {
		options := option.SOCKSOutboundOptions{Version: test.version, UDPOverTCP: test.uot}
		options.ServerOptions = option.ServerOptions{Server: "127.0.0.1", ServerPort: 1080}
		outbound, err := NewOutbound(context.Background(), nil, log.NewNOPFactory().NewLogger(""), "socks", options)
		require.NoError(t, err, test.version)
		require.Contains(t, outbound.Network(), N.NetworkTCP)
		if test.udp {
			require.Contains(t, outbound.Network(), N.NetworkUDP, test.version)
		} else {
			require.NotContains(t, outbound.Network(), N.NetworkUDP, test.version)
		}
		options.Network = option.NetworkList(N.NetworkUDP)
		_, err = NewOutbound(context.Background(), nil, log.NewNOPFactory().NewLogger(""), "socks", options)
		require.Equal(t, test.udp, err == nil, test.version)
	}
}
