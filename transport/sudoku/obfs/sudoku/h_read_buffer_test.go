package sudoku

import (
	"bytes"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

// The padding that ends a message stays undecoded until the next one. It kept the 32 KiB buffer of
// every idle connection.
func TestH_IdleReaderReturnsItsBuffer(t *testing.T) {
	table := NewTable("idle-seed", "prefer_entropy")
	var wire mockConn
	writer := NewPackedConn(&wire, table, 100, 100) // always padding at the end
	message := bytes.Repeat([]byte("sudoku"), 1000)
	_, err := writer.Write(message)
	require.NoError(t, err)

	reader := NewPackedConn(&wire, table, 100, 100)
	wire.readBuf, wire.writeBuf = wire.writeBuf, nil
	for range 3 {
		got := make([]byte, len(message))
		_, err = io.ReadFull(reader, got)
		require.NoError(t, err)
		require.Equal(t, message, got)
		require.NotEmpty(t, reader.reader.pending())
		require.False(t, reader.reader.pooled)

		_, err = writer.Write(message)
		require.NoError(t, err)
		wire.readBuf, wire.writeBuf = append(wire.readBuf, wire.writeBuf...), nil
	}
}
