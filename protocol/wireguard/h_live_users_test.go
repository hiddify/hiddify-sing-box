package wireguard

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

// A box may be closed while a hot reload goes on: the peers must not go into the closed device.
func TestH_NoNewPeersAfterTheEnd(t *testing.T) {
	require.ErrorIs(t, new(Endpoint).updatePeers(nil, nil), net.ErrClosed)
}
