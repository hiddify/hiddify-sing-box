package wireguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

// A bind that was not opened yet has no context to dial with: the endpoint stores its device
// before it is brought up, and the peer fallback and the MTU discovery send through it from their
// own goroutines. That send ended in a panic (cannot create context from nil parent).
func TestClientBindSendBeforeOpen(t *testing.T) {
	bind := NewClientBind(context.Background(), logger.NOP(), &hLoopbackDialer{}, M.SocksaddrFromNetIP(netip.MustParseAddrPort("127.0.0.1:51820")), [3]uint8{})
	err := bind.Send([][]byte{{1, 2, 3, 4, 5}}, remoteEndpoint(netip.MustParseAddrPort("127.0.0.1:51820")), 0)
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("a send before the bind is opened: %v, want net.ErrClosed", err)
	}
	if err = bind.SendWithoutModify([][]byte{{1, 2, 3, 4, 5}}, remoteEndpoint(netip.MustParseAddrPort("127.0.0.1:51820")), 0); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("a send without modify before the bind is opened: %v, want net.ErrClosed", err)
	}
	// it still opens afterwards
	if _, _, err = bind.Open(0); err != nil {
		t.Fatal(err)
	}
	defer bind.Close()
	if err = bind.Send([][]byte{{1, 2, 3, 4, 5}}, remoteEndpoint(netip.MustParseAddrPort("127.0.0.1:51820")), 0); err != nil {
		t.Fatalf("a send after the bind is opened: %v", err)
	}
}
