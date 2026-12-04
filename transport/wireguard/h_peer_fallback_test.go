package wireguard

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/wireguard-go/conn"
)

// A move redials a bind connected to the peer's address, and only that kind of bind.
func TestH_PeerFallbackMove(t *testing.T) {
	v4, v6 := netip.MustParseAddrPort("162.159.192.1:2408"), netip.MustParseAddrPort("[2606:4700:d0::1]:2408")
	e := &Endpoint{
		options: EndpointOptions{Context: context.Background(), Logger: logger.NOP(), PeerFallback: []netip.AddrPort{v6}},
		peers:   []peerConfig{{endpoint: v4}},
	}
	connected := NewClientBind(context.Background(), logger.NOP(), nil, M.SocksaddrFromNetIP(v4), [3]uint8{})
	f := newPeerFallback(e, connected)
	f.Check() // nothing sent: no move
	if connected.destination != M.SocksaddrFromNetIP(v4) {
		t.Fatal("moved while idle")
	}
	if newPeerFallback(&Endpoint{options: e.options, peers: []peerConfig{{}}}, connected) != nil {
		t.Error("a peer without an IP address got a fallback")
	}
	e.fallback = f
	e.pathChanged() // on the first address: nothing to move, no panic without a prober
}

// The peer's reserved bytes go to its fallback addresses too: the standard bind writes them by
// address, so a message to a fallback address left without them.
func TestH_PeerFallbackAddressesGetReservedBytes(t *testing.T) {
	first, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	fallback, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer fallback.Close()
	reserved := [3]uint8{0x57, 0x3d, 0x35}
	e := &Endpoint{
		options: EndpointOptions{Context: context.Background(), Logger: logger.NOP(), PeerFallback: []netip.AddrPort{fallback.LocalAddr().(*net.UDPAddr).AddrPort()}},
		peers:   []peerConfig{{endpoint: first.LocalAddr().(*net.UDPAddr).AddrPort(), reserved: reserved}},
	}
	bind := conn.NewStdNetBind(nil).(*conn.StdNetBind)
	if _, _, err = bind.Open(0); err != nil {
		t.Fatal(err)
	}
	defer bind.Close()
	bind.SetReservedForEndpoint(e.peers[0].endpoint, reserved) // as Start does
	e.setFallbackReserved(bind)
	for _, peer := range []*net.UDPConn{first, fallback} {
		endpoint, err := bind.ParseEndpoint(peer.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		const offset = 16
		message := append(make([]byte, offset), 1, 0, 0, 0, 0xaa, 0xbb)
		if err = bind.Send([][]byte{message}, endpoint, offset); err != nil {
			t.Fatal(err)
		}
		peer.SetReadDeadline(time.Now().Add(2 * time.Second))
		buffer := make([]byte, 64)
		n, _, err := peer.ReadFromUDP(buffer)
		if err != nil {
			t.Fatal(err)
		}
		if want := []byte{1, 0x57, 0x3d, 0x35, 0xaa, 0xbb}; !bytes.Equal(buffer[:n], want) {
			t.Errorf("message to %s: got %x, want %x", peer.LocalAddr(), buffer[:n], want)
		}
	}
}
