//go:build with_gvisor

package masque

import (
	"context"
	"net/netip"
	"testing"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

// Closing the device twice is not a panic, and a packet the stack sends after the close gives
// back the reference taken for the queue it does not go into.
func TestH_StackDeviceClose(t *testing.T) {
	device, err := newStackDevice(DeviceOptions{
		Context: context.Background(),
		Logger:  logger.NOP(),
		MTU:     DefaultMTU,
		Address: []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
	})
	require.NoError(t, err)
	require.NoError(t, device.Close())
	require.NotPanics(t, func() { require.NoError(t, device.Close()) })

	packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte("after the close"))})
	defer packet.DecRef()
	var list stack.PacketBufferList
	list.PushBack(packet)
	_, sendErr := (*wireEndpoint)(device).WritePackets(list)
	require.IsType(t, &tcpip.ErrClosedForSend{}, sendErr)
	require.EqualValues(t, 1, packet.ReadRefs(), "the reference for the queue was kept")
}

// The packets the stack queued for the device and no read took are released when it closes: the
// reference each took for the queue was kept, and the buffers leaked with every closed tunnel.
func TestH_StackDeviceCloseReleasesQueuedPackets(t *testing.T) {
	device, err := newStackDevice(DeviceOptions{
		Context: context.Background(),
		Logger:  logger.NOP(),
		MTU:     DefaultMTU,
		Address: []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
	})
	require.NoError(t, err)
	var packets []*stack.PacketBuffer
	for range 3 {
		packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte("queued"))})
		defer packet.DecRef()
		var list stack.PacketBufferList
		list.PushBack(packet)
		n, sendErr := (*wireEndpoint)(device).WritePackets(list)
		require.Nil(t, sendErr)
		require.Equal(t, 1, n)
		require.EqualValues(t, 2, packet.ReadRefs(), "the queue holds it")
		packets = append(packets, packet)
	}
	require.NoError(t, device.Close())
	for _, packet := range packets {
		require.EqualValues(t, 1, packet.ReadRefs(), "the queue's reference is released")
	}
}
