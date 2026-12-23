package v2raygrpc

import (
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/encoding"
	_ "google.golang.org/grpc/encoding/proto"
	"google.golang.org/grpc/mem"
)

// A message a little above 32 KB must not take a buffer of 1 MB.
func TestH_BufferFitsTheMessage(t *testing.T) {
	for _, size := range []int{1 << 10, 16 << 10, 32 << 10, 64 << 10, 128 << 10} {
		buffer := mem.DefaultBufferPool().Get(size + 5)
		require.Len(t, *buffer, size+5)
		require.LessOrEqual(t, cap(*buffer), 4*(size+5), "for %d bytes", size)
		mem.DefaultBufferPool().Put(buffer)
	}
	encoded, err := encoding.GetCodecV2("proto").Marshal(&Hunk{Data: make([]byte, 32<<10)})
	require.NoError(t, err)
	require.LessOrEqual(t, cap(encoded[0].ReadOnlyData()), 128<<10)
	encoded.Free()
}
