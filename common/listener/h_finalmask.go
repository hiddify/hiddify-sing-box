package listener

import (
	"net"
	"strings"

	"github.com/sagernet/sing-box/common/proxyproto"
	"github.com/sagernet/sing-box/hiddify/finalmask"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

// hMask puts the udp masks of the inbound on its socket.
func (l *Listener) hMask(conn net.PacketConn) (net.PacketConn, error) {
	if l.listenOptions.FinalMask.IsEmpty() {
		return l.hMendUDP(conn)
	}
	masks, err := finalmask.Build(l.listenOptions.FinalMask)
	if err != nil {
		conn.Close()
		return nil, E.Cause(err, "finalmask")
	}
	masked, err := masks.WrapPacketConnServer(conn)
	if err != nil {
		conn.Close()
		return nil, E.Cause(err, "finalmask")
	}
	l.hPackets = masked
	return l.hMendUDP(masked)
}

// hMaskTCP puts the tcp masks of the inbound on the connections it accepts.
func (l *Listener) hMaskTCP(listener net.Listener) (net.Listener, error) {
	if l.listenOptions.FinalMask.IsEmpty() {
		return listener, nil
	}
	options := *l.listenOptions.FinalMask
	for i, mask := range options.TCP {
		if !strings.EqualFold(mask.Type, "proxy-protocol") {
			continue
		}
		if i != len(options.TCP)-1 {
			listener.Close()
			return nil, E.New("finalmask.tcp[", i, "] proxy-protocol: on an inbound it has to be the last mask, next to the socket")
		}
		// proxy_protocol, which also has the inbound know the client's address
		options.TCP = options.TCP[:i]
		if !l.listenOptions.ProxyProtocol && !l.listenOptions.ProxyProtocolAcceptNoHeader {
			listener = proxyproto.NewListener(listener, false)
		}
	}
	masks, err := finalmask.Build(&options)
	if err != nil {
		listener.Close()
		return nil, E.Cause(err, "finalmask")
	}
	if !masks.HasTCP() {
		return listener, nil
	}
	// some settings are read only when a connection comes: a wrong one fails the start, not every client
	probe, other := net.Pipe()
	defer other.Close()
	masked, err := masks.WrapConnServer(probe)
	if err != nil {
		listener.Close()
		return nil, E.Cause(err, "finalmask")
	}
	masked.Close()
	return &hMaskedListener{listener, masks, l.logger}, nil
}

type hMaskedListener struct {
	net.Listener
	masks  *finalmask.Masks
	logger logger.Logger
}

// Accept does not wait for the client: the masks read what they need with the first Read. One the masks refuse is
// closed, and the next is waited for: an error of Accept ends the listener.
func (l *hMaskedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		masked, err := l.masks.WrapConnServer(conn)
		if err == nil {
			return masked, nil
		}
		l.logger.Error(E.Cause(err, "finalmask: connection from ", conn.RemoteAddr()))
	}
}
