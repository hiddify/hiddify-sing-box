package headlessapi

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/pion/transport/v4/stdnet"
	"github.com/stretchr/testify/require"
)

// hDetour is an outbound that is no resolving dialer: what a call has when it has a detour. It
// takes every connection itself.
type hDetour struct {
	access sync.Mutex
	dialed []string
}

func (d *hDetour) DialContext(_ context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.access.Lock()
	d.dialed = append(d.dialed, network+" "+destination.String())
	d.access.Unlock()
	here, there := net.Pipe()
	go io.Copy(there, there)
	return here, nil
}

func (d *hDetour) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, io.ErrClosedPipe
}

type hDNSRouter struct{ adapter.DNSRouter }

func (hDNSRouter) Lookup(_ context.Context, domain string, _ adapter.DNSQueryOptions) ([]netip.Addr, error) {
	if domain != "turn.example" {
		return nil, io.EOF
	}
	return []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("::ffff:192.0.2.1")}, nil
}

// The names of a call's STUN and TURN servers are resolved by sing-box and its TURN connections
// go through the outbound's dialer, also with a detour. They were resolved by a type assertion on
// the dialer, which ended the app with a detour, and dialed past the detour.
func TestH_ICENetworkUsesTheDetour(t *testing.T) {
	local, err := stdnet.NewNet()
	require.NoError(t, err)
	detour := new(hDetour)
	network := &iceNetwork{local: local, dialer: detour, dnsRouter: hDNSRouter{}}

	address, err := network.ResolveUDPAddr("udp4", "turn.example:3478")
	require.NoError(t, err)
	require.Equal(t, "192.0.2.1:3478", address.String())
	address, err = network.ResolveUDPAddr("udp6", "turn.example:3478")
	require.NoError(t, err)
	require.Equal(t, "[2001:db8::1]:3478", address.String())
	_, err = network.ResolveUDPAddr("udp4", "other.example:3478")
	require.Error(t, err)

	tcpAddress, err := network.ResolveTCPAddr("tcp4", "turn.example:443")
	require.NoError(t, err)
	conn, err := network.DialTCP("tcp4", nil, tcpAddress)
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte("ping"))
	require.NoError(t, err)
	answer := make([]byte, 4)
	_, err = io.ReadFull(conn, answer)
	require.NoError(t, err)
	require.Equal(t, "ping", string(answer))
	require.Equal(t, []string{"tcp4 192.0.2.1:443"}, detour.dialed)

	// without a DNS router an address still works, and a name is an error
	network.dnsRouter = nil
	_, err = network.ResolveUDPAddr("udp", "192.0.2.7:1")
	require.NoError(t, err)
	_, err = network.ResolveUDPAddr("udp", "turn.example:1")
	require.Error(t, err)
}
