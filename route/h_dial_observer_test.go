package route

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type hDial struct {
	tag, destination string
	err              error
}

type hDialRecorder struct {
	mu    sync.Mutex
	dials []hDial
}

func (r *hDialRecorder) ObserveDial(tag string, destination string, err error) {
	r.mu.Lock()
	r.dials = append(r.dials, hDial{tag, destination, err})
	r.mu.Unlock()
}

func (r *hDialRecorder) all() []hDial {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]hDial(nil), r.dials...)
}

// hDialOutbound is an outbound whose dials fail with err, or open a pipe.
type hDialOutbound struct {
	err error
}

func (o *hDialOutbound) Type() string           { return "test" }
func (o *hDialOutbound) Tag() string            { return "proxy" }
func (o *hDialOutbound) Network() []string      { return []string{N.NetworkTCP, N.NetworkUDP} }
func (o *hDialOutbound) Dependencies() []string { return nil }
func (o *hDialOutbound) Status() adapter.Status { return adapter.StatusReady }
func (o *hDialOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if o.err != nil {
		return nil, o.err
	}
	local, remote := net.Pipe()
	go func() {
		<-ctx.Done()
		remote.Close()
	}()
	return local, nil
}

func (o *hDialOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if o.err != nil {
		return nil, o.err
	}
	return net.ListenPacket("udp", "127.0.0.1:0")
}

// The connection manager tells the dial observer (the monitoring's failure check) how every
// connection through an outbound opened, by the outbound and the destination's host.
func TestH_DialObserverHearsEveryConnection(t *testing.T) {
	recorder := &hDialRecorder{}
	ctx := service.ContextWithDefaultRegistry(context.Background())
	ctx = service.ContextWith[adapter.DialObserver](ctx, recorder)
	manager := NewConnectionManager(ctx, log.NewNOPFactory().NewLogger("connection"))
	require.NoError(t, manager.Start(adapter.StartStateInitialize, adapter.NewScope(ctx, log.NewNOPFactory().NewLogger("scope"))))
	refused := errors.New("refused")

	run := func(outbound *hDialOutbound, packet bool, want int) {
		closed := make(chan struct{})
		onClose := func(error) {
			select {
			case <-closed:
			default:
				close(closed)
			}
		}
		metadata := adapter.InboundContext{Destination: M.ParseSocksaddr("site.example:443")}
		app, core := net.Pipe()
		defer app.Close()
		connCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		if packet {
			metadata.Network = N.NetworkUDP
			packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
			require.NoError(t, err)
			defer packetConn.Close()
			go manager.NewPacketConnection(connCtx, outbound, bufio.NewPacketConn(packetConn), metadata, onClose)
		} else {
			metadata.Network = N.NetworkTCP
			go manager.NewConnection(connCtx, outbound, core, metadata, onClose)
		}
		require.Eventually(t, func() bool { return len(recorder.all()) == want }, 3*time.Second, 5*time.Millisecond)
	}

	run(&hDialOutbound{err: refused}, false, 1)
	run(&hDialOutbound{}, false, 2)
	run(&hDialOutbound{err: refused}, true, 3)
	dials := recorder.all()
	for i, dial := range dials {
		require.Equal(t, "proxy", dial.tag)
		require.Equal(t, "site.example", dial.destination)
		if i == 1 {
			require.NoError(t, dial.err)
		} else {
			require.ErrorIs(t, dial.err, refused)
		}
	}
}
