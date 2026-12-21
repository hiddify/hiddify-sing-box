package wireguard

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/devicelife"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

// The stack device starts once and never after its close: a start after the close sent on the
// events channel the close had closed, a panic, and a second start blocked for good.
func TestH_StackDeviceStartsOnceAndNotAfterClose(t *testing.T) {
	newDevice := func() *stackDevice {
		device, err := newStackDevice(DeviceOptions{
			Context: context.Background(),
			Logger:  logger.NOP(),
			MTU:     1420,
			Address: []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
		})
		require.NoError(t, err)
		return device
	}
	closed := newDevice()
	require.NoError(t, closed.Close())
	require.NotPanics(t, func() { require.ErrorIs(t, closed.Start(), os.ErrClosed) })

	twice := newDevice()
	defer twice.Close()
	require.NoError(t, twice.Start())
	result := make(chan error, 1)
	go func() { result <- twice.Start() }()
	select {
	case err := <-result:
		require.ErrorIs(t, err, devicelife.ErrStarted)
	case <-time.After(5 * time.Second):
		t.Fatal("a second start blocks")
	}
}
