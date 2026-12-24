package sudoku

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

type hWriteCounter struct {
	bytes.Buffer
	writes int
}

func (w *hWriteCounter) Write(p []byte) (int, error) {
	w.writes++
	return w.Buffer.Write(p)
}

// The record layer below seals every write as a record of its own.
func TestH_DatagramIsOneWrite(t *testing.T) {
	var w hWriteCounter
	require.NoError(t, WriteDatagram(&w, "192.0.2.1:53", []byte("query")))
	require.Equal(t, 1, w.writes)
	addr, payload, err := NewUoTReader(&w).ReadDatagram()
	require.NoError(t, err)
	require.Equal(t, "192.0.2.1:53", addr.String())
	require.Equal(t, "query", string(payload))
}

// The length field has 16 bits: 65536 went out as 0 and the stream lost its framing.
func TestH_DatagramTooLongIsRefused(t *testing.T) {
	var w hWriteCounter
	require.Error(t, WriteDatagram(&w, "192.0.2.1:53", make([]byte, 65536)))
	require.Zero(t, w.Len())
}
