package awg

import (
	"testing"

	"github.com/sagernet/sing-box/option"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/stretchr/testify/require"
)

func TestH_RefusesSizesThatCrash(t *testing.T) {
	build := func(awg option.AwgOptions) error {
		_, err := genIpcConfig(option.AwgEndpointOptions{PrivateKey: hKey(t).String(), Awg: awg}, nil)
		return err
	}
	for _, awg := range []option.AwgOptions{
		{},
		{Jc: 128, Jmin: 40, Jmax: 1280, S1: 100, S2: 100, S3: 100, S4: 100},
		{Jmin: 1, Jmax: 1 << 20}, // no junk is sent
		{S4: device.MaxMessageSize - device.MessageTransportSize},
	} {
		require.NoError(t, build(awg), "%+v", awg)
	}
	for _, awg := range []option.AwgOptions{
		{Jc: 1 << 30},
		{Jc: 65535, Jmin: 1, Jmax: 65535},
		{Jc: 1, Jmin: 2, Jmax: 1},
		{S4: 65535},
		{S1: -1},
	} {
		require.Error(t, build(awg), "%+v", awg)
	}
}
