package awg

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type hLocalRouter struct {
	adapter.Router
	metadata adapter.InboundContext
}

func (r *hLocalRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	r.metadata = metadata
}

// Only a connection to the tunnel's own address is for this host: a peer that connects to
// another host of the tunnel's subnet goes there, not to loopback.
func TestH_AWGOnlyItsOwnAddressIsLocal(t *testing.T) {
	router := &hLocalRouter{}
	endpoint := &Endpoint{
		address: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")},
		router:  router,
		logger:  log.NewNOPFactory().Logger(),
	}
	source := M.ParseSocksaddr("10.0.0.2:40000")

	endpoint.NewConnectionEx(context.Background(), nil, source, M.ParseSocksaddr("10.0.0.1:80"), nil)
	require.Equal(t, "127.0.0.1:80", router.metadata.Destination.String(), "its own address")

	endpoint.NewConnectionEx(context.Background(), nil, source, M.ParseSocksaddr("10.0.0.3:80"), nil)
	require.Equal(t, "10.0.0.3:80", router.metadata.Destination.String(), "another host of the subnet")
	require.False(t, router.metadata.OriginDestination.IsValid())
}
