package daemon

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"google.golang.org/grpc"
)

type hStatusStream struct {
	grpc.ServerStream
	onFrame func(*Status) error
}

func (s *hStatusStream) Context() context.Context  { return context.Background() }
func (s *hStatusStream) Send(status *Status) error { return s.onFrame(status) }

type hTaggedOutbound struct{ adapter.Outbound }

func (hTaggedOutbound) Tag() string  { return "proxy" }
func (hTaggedOutbound) Type() string { return "direct" }

// hCoreWithTraffic is a core that has sent size bytes.
func hCoreWithTraffic(t *testing.T, size int) *Instance {
	manager := trafficcontrol.NewManager()
	near, far := net.Pipe()
	t.Cleanup(func() { near.Close(); far.Close() })
	go io.Copy(io.Discard, far)
	conn := manager.RoutedConnection(context.Background(), near, adapter.InboundContext{OutboundChain: []adapter.Outbound{hTaggedOutbound{}}}, nil, nil)
	if _, err := conn.Write(make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	return &Instance{trafficManager: manager}
}

func hStatusBytes(status *Status) int64 { return status.Uplink + status.Downlink }

// The core is replaced between two frames of the status stream: the speed is never negative.
func TestH_SubscribeStatusAcrossRestart(t *testing.T) {
	first, second := hCoreWithTraffic(t, 400), hCoreWithTraffic(t, 100)
	service := NewStartedService(ServiceOptions{Context: context.Background()})
	steps := []struct {
		speed int64
		next  *Instance
	}{{0, first}, {0, second}, {100, second}, {0, nil}, {0, first}, {400, nil}}
	service.instance = first
	frame := 0
	err := service.SubscribeStatus(&SubscribeStatusRequest{Interval: int64(time.Millisecond)}, &hStatusStream{onFrame: func(status *Status) error {
		if hStatusBytes(status) != steps[frame].speed {
			t.Errorf("frame %d: speed %d, want %d", frame, hStatusBytes(status), steps[frame].speed)
		}
		service.serviceAccess.Lock()
		service.instance = steps[frame].next
		service.serviceAccess.Unlock()
		if frame++; frame == len(steps) {
			return io.EOF
		}
		return nil
	}})
	if err != io.EOF {
		t.Fatal(err)
	}
}
