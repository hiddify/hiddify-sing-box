package connectip

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"github.com/sagernet/quic-go/quicvarint"
	"github.com/stretchr/testify/require"
)

func TestParseVarint(t *testing.T) {
	for _, tc := range []uint64{0, 1, 63, 64, 16383, 16384, 1_073_741_823} {
		enc := quicvarint.Append(nil, tc)
		v, n, ok := parseVarint(enc)
		require.True(t, ok)
		require.Equal(t, tc, v)
		require.Equal(t, len(enc), n)
	}
}

func TestH2DatagramStreamSendDatagram(t *testing.T) {
	reader, writer := io.Pipe()
	stream := &h2DatagramStream{
		requestBody:  writer,
		responseBody: io.NopCloser(bytes.NewReader(nil)),
	}

	payload := []byte{0x45, 0x00, 0x00, 0x14}
	datagram := append(append([]byte{}, contextIDZero...), payload...)

	errCh := make(chan error, 1)
	go func() {
		defer close(errCh)
		buf, err := io.ReadAll(reader)
		if err != nil {
			errCh <- err
			return
		}
		capType, capPayload, consumed, ok, err := parseH2Capsule(buf)
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, len(buf), consumed)
		require.Equal(t, h2DatagramCapsuleType, capType)
		require.Equal(t, payload, capPayload)
	}()

	err := stream.SendDatagram(datagram)
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	require.NoError(t, <-errCh)
}

func TestH2DatagramStreamReceiveDatagram(t *testing.T) {
	nonDatagramCapsule := buildCapsule(7, []byte("ignore"))
	payload := []byte{0x60, 0x00, 0x00, 0x00}
	datagramCapsule := buildCapsule(h2DatagramCapsuleType, payload)

	_, writer := io.Pipe()
	stream := &h2DatagramStream{
		requestBody:  writer,
		responseBody: io.NopCloser(bytes.NewReader(append(nonDatagramCapsule, datagramCapsule...))),
	}

	got, err := stream.ReceiveDatagram(context.Background())
	require.NoError(t, err)
	require.Equal(t, append(append([]byte{}, contextIDZero...), payload...), got)
}

func buildCapsule(capsuleType uint64, payload []byte) []byte {
	buf := make([]byte, 0, 16+len(payload))
	buf = quicvarint.Append(buf, capsuleType)
	buf = quicvarint.Append(buf, uint64(len(payload)))
	buf = append(buf, payload...)
	return buf
}

// The parser of the source, which this package replaced for reading; the test of sending uses it.
func parseH2Capsule(buf []byte) (capsuleType uint64, payload []byte, consumed int, ok bool, err error) {
	capsuleType, typeLen, ok := parseVarint(buf)
	if !ok {
		return 0, nil, 0, false, nil
	}
	payloadLen, payloadLenLen, ok := parseVarint(buf[typeLen:])
	if !ok {
		return 0, nil, 0, false, nil
	}
	headerLen := typeLen + payloadLenLen
	totalLen := headerLen + int(payloadLen)
	if totalLen < headerLen {
		return 0, nil, 0, false, errors.New("connect-ip: malformed capsule length")
	}
	if len(buf) < totalLen {
		return 0, nil, 0, false, nil
	}
	return capsuleType, buf[headerLen:totalLen], totalLen, true, nil
}

func parseVarint(buf []byte) (v uint64, n int, ok bool) {
	if len(buf) == 0 {
		return 0, 0, false
	}
	prefix := buf[0] >> 6
	n = 1 << prefix
	if len(buf) < n {
		return 0, 0, false
	}
	v = uint64(buf[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = (v << 8) | uint64(buf[i])
	}
	return v, n, true
}
