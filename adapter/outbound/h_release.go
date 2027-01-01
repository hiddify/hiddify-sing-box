package outbound

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/hiddify/sunset"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// HRelease lets the manager of a closed box go of its outbounds (box.hRelease). What asks for one after
// that finds none, and the default one refuses.
func (m *Manager) HRelease() {
	m.access.Lock()
	defer m.access.Unlock()
	m.outbounds, m.sortedOutbounds = nil, nil
	m.outboundByTag = make(map[string]adapter.Outbound)
	m.insecure = make(map[string]string)
	m.sunsets = make(map[string]*sunset.Subject)
	m.servers = make(map[string]string)
	m.firstOutbound = nil
	m.defaultOutbound = &closedOutbound{NewAdapter("closed", "closed", []string{N.NetworkTCP, N.NetworkUDP}, nil)}
}

type closedOutbound struct{ Adapter }

func (*closedOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, net.ErrClosed
}

func (*closedOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

// HCloseUnstarted closes what was created and never started (adapter.Unstarted).
func (m *Manager) HCloseUnstarted() error {
	return m.unstarted.Close()
}
