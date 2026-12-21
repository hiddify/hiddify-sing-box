package daemon

import (
	"context"
	"errors"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	adapterService "github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/stretchr/testify/require"
)

// hBlockingService holds the box's start until released, as a service that waits for the network.
type hBlockingService struct {
	started chan struct{}
	release chan struct{}
}

func (s *hBlockingService) Name() string { return "blocking" }

func (s *hBlockingService) Start(stage adapter.StartStage, _ *adapter.Scope) error {
	if stage == adapter.StartStateStart {
		close(s.started)
		<-s.release
	}
	return nil
}

func (s *hBlockingService) Close() error { return nil }

// A start that InterruptStart gives up returns ErrStartInterrupted, a context.Canceled, and leaves
// the status idle: it returned nil, which the caller took for a start that worked, with the status
// left at STARTING and nothing running.
func TestH_InterruptedStartSaysSo(t *testing.T) {
	blocking := &hBlockingService{started: make(chan struct{}), release: make(chan struct{})}
	s := NewStartedService(ServiceOptions{
		Context:       hBoxContext(),
		Handler:       &debugOnlyHandler{},
		LogMaxLines:   10,
		ExtraServices: []adapter.LifecycleService{blocking},
	})
	result := make(chan error, 1)
	go func() {
		result <- s.StartOrReloadService(context.Background(), `{"log": {"disabled": true}}`, &OverrideOptions{})
	}()
	select {
	case <-blocking.started:
	case err := <-result:
		t.Fatal("the start ended before its service started: ", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the service did not start")
	}
	s.InterruptStart()
	close(blocking.release)
	var err error
	select {
	case err = <-result:
	case <-time.After(10 * time.Second):
		t.Fatal("the interrupted start did not return")
	}
	require.ErrorIs(t, err, ErrStartInterrupted)
	require.True(t, errors.Is(err, context.Canceled))
	s.serviceAccess.RLock()
	status := s.serviceStatus.Status
	s.serviceAccess.RUnlock()
	require.Equal(t, ServiceStatus_IDLE, status, "nothing runs")
	require.NoError(t, s.CloseService())
}

// hBoxContext is a context for a box of direct outbounds only (include imports this package).
func hBoxContext() context.Context {
	outbounds := outbound.NewRegistry()
	direct.RegisterOutbound(outbounds)
	transports := dns.NewTransportRegistry()
	local.RegisterTransport(transports)
	return box.Context(context.Background(), inbound.NewRegistry(), outbounds, endpoint.NewRegistry(), transports, adapterService.NewRegistry(), certificate.NewRegistry())
}
