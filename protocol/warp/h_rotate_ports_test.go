package warp

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

// Without a network no port is to blame for the missing handshake: a tunnel was built anew on
// another port every ten seconds.
func TestH_PortsAreNotRotatedWithoutNetwork(t *testing.T) {
	original := firstHandshakeWait
	firstHandshakeWait = 20 * time.Millisecond
	t.Cleanup(func() { firstHandshakeWait = original })
	ctx := pause.WithDefaultManager(context.Background())
	manager := service.FromContext[pause.Manager](ctx)
	manager.NetworkPause()
	w := &WARPEndpoint{
		ctx:      ctx,
		logger:   log.NewNOPFactory().NewLogger("warp"),
		mode:     modeWireGuard,
		endpoint: struct{ adapter.Outbound }{},
	}
	config := &C.WARPConfig{}
	config.Peers = slices.Grow(config.Peers, 1)[:1] // no tunnel can be made of it: the first rotation fails, and ends the function
	done := make(chan struct{})
	defer close(done)
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		w.rotatePorts(done, config, "162.159.192.1", []uint16{2408, 500}, 0)
	}()
	select {
	case <-returned:
		t.Fatal("a port was rotated without a network")
	case <-time.After(300 * time.Millisecond):
	}
	manager.NetworkWake()
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("no port was rotated once the network was back")
	}
}
