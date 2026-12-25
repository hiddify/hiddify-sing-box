package dns

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/adapter"

	mDNS "github.com/miekg/dns"
)

// HRelease lets the manager of a closed box go of its servers (box.hRelease): a server that asks through
// a group holds all members of it. What asks for one after that finds none, and the default one refuses.
func (m *TransportManager) HRelease() {
	m.access.Lock()
	defer m.access.Unlock()
	m.transports, m.sortedTransports, m.fakeIPTransport = nil, nil, nil
	m.transportByTag = make(map[string]adapter.DNSTransport)
	m.defaultTransport = &closedTransport{NewTransportAdapter("closed", "closed", nil)}
}

type closedTransport struct{ TransportAdapter }

func (*closedTransport) Start(adapter.StartStage, *adapter.Scope) error { return nil }

func (*closedTransport) Close() error { return nil }

func (*closedTransport) Reset() {}

func (*closedTransport) Exchange(context.Context, *mDNS.Msg) (*mDNS.Msg, error) {
	return nil, net.ErrClosed
}

func (*closedTransport) ExchangeAsync(_ context.Context, _ *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	callback(nil, net.ErrClosed)
}
