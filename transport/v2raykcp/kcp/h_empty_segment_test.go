package kcp_test

import (
	"testing"

	. "github.com/sagernet/sing-box/transport/v2raykcp/kcp"
	"github.com/xtls/xray-core/common/buf"

	"github.com/stretchr/testify/require"
)

// An empty data segment put an empty buffer in the queue, and reading it panicked.
func TestH_ConnectionEmptySegment(t *testing.T) {
	conn := NewConnection(ConnMetadata{Conversation: 1}, buf.DiscardBytes, NoOpCloser(0), &Config{
		Mtu: 1350, Tti: 50, UplinkCapacity: 5, DownlinkCapacity: 20, CwndMultiplier: 20, MaxSendingWindow: 2 << 20,
	})
	defer conn.Terminate()
	var segments []Segment
	for i, payload := range []string{"abc", "", "d"} {
		segment := &DataSegment{Conv: 1, Number: uint32(i)}
		segment.Data().WriteString(payload)
		segments = append(segments, segment)
	}
	conn.Input(segments)
	mb, err := conn.ReadMultiBuffer()
	require.NoError(t, err)
	require.Equal(t, "abcd", buf.Compact(mb).String())
}
