package sudoku

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

// The network manager finds the outbound's reset on a network change. The method had an older
// signature, so it was never called.
func TestH_SudokuInterfaceUpdated(t *testing.T) {
	t.Parallel()
	out, err := NewOutbound(context.Background(), nil, log.NewNOPFactory().Logger(), "sudoku-out", option.SudokuOutboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 443},
		Key:           "test-key",
	})
	require.NoError(t, err)
	listener, isListener := out.(adapter.InterfaceUpdateListener)
	require.True(t, isListener, "the network manager does not find InterfaceUpdated")
	listener.InterfaceUpdated(context.Background())
}
