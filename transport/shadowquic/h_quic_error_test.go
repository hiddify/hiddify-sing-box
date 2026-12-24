//go:build with_quic

package shadowquic

import (
	"io"
	"net"
	"testing"

	quic "github.com/metacubex/jls-quic-go"

	"github.com/stretchr/testify/require"
)

// A peer that stops a stream with code 0 closed it as usual: it was logged as an error.
func TestH_RemoteStreamCloseIsClosed(t *testing.T) {
	remote := wrapQUICError(&quic.StreamError{Remote: true})
	require.ErrorIs(t, remote, net.ErrClosed)
	require.NotErrorIs(t, remote, io.EOF)
	require.ErrorIs(t, wrapQUICError(&quic.StreamError{}), io.EOF)
	require.NotErrorIs(t, wrapQUICError(&quic.StreamError{Remote: true, ErrorCode: 1}), net.ErrClosed)
}
