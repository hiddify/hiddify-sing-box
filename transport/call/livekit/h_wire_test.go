package livekit

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

// A length that does not fit is a bad message, not the end of the app: the sum with the position
// was negative.
func TestH_HugeLengthIsAnError(t *testing.T) {
	for _, length := range []uint64{4, 1 << 31, 1<<32 - 1, 1<<63 - 1, 1 << 63, 1<<64 - 1} {
		message := append(binary.AppendUvarint([]byte{0x12}, length), 'a', 'b', 'c')
		require.NotPanics(t, func() {
			_, ok := DecodeDataPacketUser(message)
			require.False(t, ok)
			_, err := (&pbReader{buf: message, pos: 1}).bytes()
			require.Error(t, err)
			require.Error(t, (&pbReader{buf: message, pos: 1}).skipWire(wireBytes))
		}, length)
	}
	got, err := (&pbReader{buf: []byte{3, 'a', 'b', 'c'}}).bytes()
	require.NoError(t, err)
	require.Equal(t, "abc", string(got))
}
