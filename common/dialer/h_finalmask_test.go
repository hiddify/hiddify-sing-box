package dialer

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/hiddify/finalmask"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// hRecordingDialer is a ParallelNetworkDialer on the loopback that records what it was asked.
type hRecordingDialer struct {
	access  sync.Mutex
	dials   []M.Socksaddr
	listens []M.Socksaddr
}

func (d *hRecordingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return d.DialParallelNetwork(ctx, network, destination, nil, nil, 0)
}

func (d *hRecordingDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	packetConn, _, err := d.ListenSerialNetworkPacket(ctx, destination, nil, nil)
	return packetConn, err
}

func (d *hRecordingDialer) DialParallelNetwork(ctx context.Context, network string, destination M.Socksaddr, destinationAddresses []netip.Addr, strategy *C.NetworkStrategy, fallbackDelay time.Duration) (net.Conn, error) {
	d.access.Lock()
	d.dials = append(d.dials, destination)
	d.access.Unlock()
	if len(destinationAddresses) == 0 {
		destinationAddresses = []netip.Addr{destination.Addr}
	}
	return net.Dial(N.NetworkName(network), M.SocksaddrFrom(destinationAddresses[0], destination.Port).String())
}

func (d *hRecordingDialer) ListenSerialNetworkPacket(ctx context.Context, destination M.Socksaddr, destinationAddresses []netip.Addr, strategy *C.NetworkStrategy) (net.PacketConn, netip.Addr, error) {
	d.access.Lock()
	d.listens = append(d.listens, destination)
	d.access.Unlock()
	if len(destinationAddresses) == 0 {
		destinationAddresses = []netip.Addr{destination.Addr}
	}
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	return packetConn, destinationAddresses[0], err
}

func hSalamanderMasks(t *testing.T) *finalmask.Masks {
	options, err := json.UnmarshalExtended[option.FinalMaskOptions]([]byte(`{"udp":[{"type":"salamander","settings":{"password":"secret"}}]}`))
	require.NoError(t, err)
	masks, err := finalmask.Build(&options)
	require.NoError(t, err)
	return masks
}

// hSalamanderServer answers every packet it gets, through the same mask.
func hSalamanderServer(t *testing.T) netip.AddrPort {
	rawServer, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { rawServer.Close() })
	server, err := hSalamanderMasks(t).WrapPacketConnServer(rawServer)
	require.NoError(t, err)
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, addr, err := server.ReadFrom(buffer)
			if err != nil {
				return
			}
			server.WriteTo(buffer[:n], addr)
		}
	}()
	return rawServer.LocalAddr().(*net.UDPAddr).AddrPort()
}

// A direct outbound gets a domain with the addresses the route resolved, and gives both to its
// dialer. The udp masks have to get the address, as they did before the dialer took the domain:
// to a domain they open a connected socket, which cannot send to another address (udphop moves
// to another port on it), and the address the socket was opened for was not reported, so the
// route sent the packets to the domain.
func TestH_FinalMaskListenPacketOfDomainUsesItsAddress(t *testing.T) {
	server := hSalamanderServer(t)
	other := hSalamanderServer(t)
	recorder := &hRecordingDialer{}
	maskDialer := newFinalMaskDialer(context.Background(), recorder, hSalamanderMasks(t)).(ParallelNetworkDialer)

	destination := M.Socksaddr{Fqdn: "server.test", Port: server.Port()}
	packetConn, selected, err := maskDialer.ListenSerialNetworkPacket(context.Background(), destination, []netip.Addr{server.Addr()}, nil)
	require.NoError(t, err)
	defer packetConn.Close()
	require.Equal(t, server.Addr(), selected, "the address the socket was opened for")
	require.Empty(t, recorder.dials, "no connected socket")
	require.Equal(t, []M.Socksaddr{M.SocksaddrFromNetIP(server)}, recorder.listens)

	// not connected: it reaches another address too
	for _, target := range []netip.AddrPort{server, other} {
		_, err = packetConn.WriteTo([]byte("ping"), net.UDPAddrFromAddrPort(target))
		require.NoError(t, err)
		require.NoError(t, packetConn.SetReadDeadline(time.Now().Add(5*time.Second)))
		buffer := make([]byte, 2048)
		n, source, err := packetConn.ReadFrom(buffer)
		require.NoError(t, err, "answer from ", target)
		require.Equal(t, "ping", string(buffer[:n]))
		require.Equal(t, target, M.SocksaddrFromNet(source).AddrPort())
	}
}

// The same for a connected UDP socket: the mask gets the address, not the domain.
func TestH_FinalMaskDialUDPOfDomainUsesItsAddress(t *testing.T) {
	server := hSalamanderServer(t)
	recorder := &hRecordingDialer{}
	maskDialer := newFinalMaskDialer(context.Background(), recorder, hSalamanderMasks(t)).(ParallelNetworkDialer)

	destination := M.Socksaddr{Fqdn: "server.test", Port: server.Port()}
	conn, err := maskDialer.DialParallelNetwork(context.Background(), N.NetworkUDP, destination, []netip.Addr{server.Addr()}, nil, 0)
	require.NoError(t, err)
	defer conn.Close()
	require.Empty(t, recorder.dials, "the socket under a udp mask is not connected")
	require.Equal(t, []M.Socksaddr{M.SocksaddrFromNetIP(server)}, recorder.listens)

	_, err = conn.Write([]byte("ping"))
	require.NoError(t, err)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	buffer := make([]byte, 2048)
	n, err := conn.Read(buffer)
	require.NoError(t, err)
	require.Equal(t, "ping", string(buffer[:n]))
}
