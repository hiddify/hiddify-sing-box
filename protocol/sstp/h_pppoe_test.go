package sstp

import (
	"runtime"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-sstp"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

func TestH_PPPoEClientOptions(t *testing.T) {
	options := sstp.ClientOptions{
		Context: t.Context(), Logger: logger.NOP(), Username: "u", Password: "p",
		PPPoE: &sstp.PPPoEOptions{Interface: "eth1"},
	}
	client, err := sstp.NewClient(options)
	if runtime.GOOS != "linux" {
		require.ErrorContains(t, err, "only on Linux")
		return
	}
	require.NoError(t, err)
	require.EqualValues(t, 1492, client.MTU())
	endpoint := &ClientEndpoint{client: client, pppoe: true}
	require.Equal(t, adapter.StatusConnecting, endpoint.Status())
	require.Equal(t, C.VPNPPPoE, endpoint.VPNStatus().ProtocolName)

	options.MTU = 1500
	_, err = sstp.NewClient(options)
	require.ErrorContains(t, err, "invalid PPPoE MTU")
	options.MTU, options.PPPoE = 0, &sstp.PPPoEOptions{}
	_, err = sstp.NewClient(options)
	require.ErrorContains(t, err, "missing PPPoE interface")
}
