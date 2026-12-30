package rtc

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestH_ChunksMakeAMessage(t *testing.T) {
	var chunks chunkBufs
	require.Nil(t, chunks.add(1, 1, 3, []byte("b")))
	require.Nil(t, chunks.add(2, 0, 2, []byte("x")))
	require.Nil(t, chunks.add(1, 1, 3, []byte("again")))
	require.Nil(t, chunks.add(1, 9, 3, []byte("no place")))
	require.Nil(t, chunks.add(1, 0, 3, []byte("a")))
	require.Equal(t, "abc", string(chunks.add(1, 2, 3, []byte("c"))))
	require.Equal(t, "xy", string(chunks.add(2, 1, 2, []byte("y"))))
	require.Zero(t, chunks.held)
}

// Parts that never become a message do not fill the memory, and the tunnel goes on after them.
func TestH_UnfinishedChunksAreBounded(t *testing.T) {
	var chunks chunkBufs
	payload := bytes.Repeat([]byte{1}, chunkSize)
	for id := range 1 << 16 {
		chunks.add(uint16(id), 0, 1<<16-1, payload)
		require.LessOrEqual(t, chunks.held, maxUnfinished)
	}
	require.Nil(t, chunks.add(7, 0, 2, []byte("a")))
	require.Equal(t, "ab", string(chunks.add(7, 1, 2, []byte("b"))))
}

// All the parts but the last of one message that is as long as one can be are bounded too.
func TestH_OneUnfinishedMessageIsBounded(t *testing.T) {
	var chunks chunkBufs
	payload := bytes.Repeat([]byte{1}, chunkSize)
	for idx := range 1<<16 - 2 {
		require.Nil(t, chunks.add(1, idx, 1<<16-1, payload))
		require.LessOrEqual(t, chunks.held, maxUnfinished)
	}
	require.Nil(t, chunks.add(7, 0, 2, []byte("a")))
	require.Equal(t, "ab", string(chunks.add(7, 1, 2, []byte("b"))))
}
