package dnstt

import (
	"net"
	"testing"

	dnstt "github.com/net2share/vaydns/client"
	"github.com/stretchr/testify/require"
)

// VayDNS computes the KCP MTU from the name length and accepts down to 25 bytes; the KCP library
// must take that MTU too, or the tunnel never comes up (hiddify-app#2810: dnstt-compat with the
// VayDNS default name length of 101 gives an MTU of 35).
func TestH_DnsttSmallComputedMTU(t *testing.T) {
	resolverConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer resolverConn.Close()

	for _, tc := range []struct {
		name   string
		compat bool
		qname  int
	}{
		{"dnstt-compat, name length 101", true, 101},
		{"vaydns defaults", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, err := dnstt.NewTunnelServer("tunnel.example-domain.com", testPubKey)
			require.NoError(t, err)
			server.DnsttCompat = tc.compat
			server.MaxQnameLen = tc.qname
			resolver, err := dnstt.NewResolver(dnstt.ResolverTypeUDP, resolverConn.LocalAddr().String())
			require.NoError(t, err)
			tunnel, err := dnstt.NewTunnel([]dnstt.Resolver{resolver}, server)
			require.NoError(t, err)
			require.NoError(t, tunnel.InitiateResolverConnection())
			require.NoError(t, tunnel.InitiateDNSPacketConn(server.Addr))
			require.NoError(t, tunnel.InitiateKCPConn(0))
			t.Logf("effective MTU %d", tunnel.TunnelServer.MTU)
		})
	}
}
