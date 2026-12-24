package process

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestH_ParseProcArgs(t *testing.T) {
	require.Equal(t, "/Applications/A.app/Contents/MacOS/A", hParseProcArgs([]byte("\x02\x00\x00\x00/Applications/A.app/Contents/MacOS/A\x00\x00\x00A\x00--flag\x00")))
	require.Equal(t, "/bin/a", hParseProcArgs([]byte("\x01\x00\x00\x00/bin/a")))
	require.Empty(t, hParseProcArgs([]byte("\x01\x00\x00\x00\x00")))
	require.Empty(t, hParseProcArgs([]byte{1, 0}))
	require.Empty(t, hParseProcArgs(nil))
}
