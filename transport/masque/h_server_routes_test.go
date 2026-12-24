package masque

import (
	"net/netip"
	"testing"

	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

// A client may only take the traffic of the networks its user is allowed to announce: one that
// announced everything received what the server sent for all the other users.
func TestH_ServerIgnoresRoutesTheUserMayNotAnnounce(t *testing.T) {
	server, err := NewServer(ServerOptions{
		Context:           t.Context(),
		Logger:            logger.NOP(),
		Path:              "/.well-known/masque/ip/{target}/{ipproto}/",
		Address:           []netip.Prefix{netip.MustParsePrefix("10.8.0.1/24")},
		UserAllowedRoutes: map[string][]netip.Prefix{"office": {netip.MustParsePrefix("192.168.7.0/24")}},
	})
	require.NoError(t, err)
	everything := []AddressRange{{Start: netip.MustParseAddr("0.0.0.0"), End: netip.MustParseAddr("255.255.255.255")}}

	stranger := &serverSession{server: server, ctx: t.Context(), user: "stranger"}
	require.NoError(t, stranger.handleRouteAdvertisement(everything))
	require.False(t, server.Contains(netip.MustParseAddr("8.8.8.8")))
	require.Nil(t, server.lookup(netip.MustParseAddr("192.168.7.1"), 6))

	office := &serverSession{server: server, ctx: t.Context(), user: "office"}
	require.NoError(t, office.handleRouteAdvertisement(everything))
	require.Same(t, office, server.lookup(netip.MustParseAddr("192.168.7.1"), 6))
	require.False(t, server.Contains(netip.MustParseAddr("8.8.8.8")))
}
