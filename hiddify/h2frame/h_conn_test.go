package h2frame

import (
	"bytes"
	"io"
	"net"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

type readerConn struct {
	net.Conn
	io.Reader
}

func (c readerConn) Read(p []byte) (int, error) { return c.Reader.Read(p) }

// The server's MAX_FRAME_SIZE reads as 16384 in every SETTINGS frame, however the reads cut the
// frames, and nothing else changes: not a DATA frame that looks like the setting.
func TestH_ConnLimitsMaxFrameSize(t *testing.T) {
	lookalike := bytes.Repeat([]byte{0, 5, 0, 16, 0, 0}, 5000)
	write := func(size uint32) []byte {
		var out bytes.Buffer
		framer := http2.NewFramer(&out, nil)
		require.NoError(t, framer.WriteSettings(
			http2.Setting{ID: http2.SettingInitialWindowSize, Val: 5 << 16},
			http2.Setting{ID: http2.SettingMaxFrameSize, Val: size},
			http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 250}))
		require.NoError(t, framer.WriteSettingsAck())
		require.NoError(t, framer.WriteData(1, false, lookalike))
		require.NoError(t, framer.WriteData(1, true, nil))
		require.NoError(t, framer.WriteSettings(http2.Setting{ID: http2.SettingMaxFrameSize, Val: size}))
		require.NoError(t, framer.WritePing(false, [8]byte{0, 5, 1, 1, 1, 1}))
		return out.Bytes()
	}
	for _, size := range []uint32{1 << 14, 1 << 20, 1<<24 - 1} {
		sent := write(size)
		for name, reader := range map[string]io.Reader{
			"whole":    bytes.NewReader(sent),
			"one byte": iotest.OneByteReader(bytes.NewReader(sent)),
			"half":     iotest.HalfReader(bytes.NewReader(sent)),
		} {
			got, err := io.ReadAll(NewConn(readerConn{Reader: reader}))
			require.NoError(t, err)
			require.True(t, bytes.Equal(write(1<<14), got), "%s, %d", name, size)
		}
	}
}
