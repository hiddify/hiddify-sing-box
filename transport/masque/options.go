package masque

import (
	"net"
	"net/netip"
	"time"

	tun "github.com/sagernet/sing-tun"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/tls"
)

type TunnelOptions struct {
	Handler              tun.Handler
	Dialer               N.Dialer
	Address              []netip.Prefix
	Endpoint             net.Addr
	TLSConfig            tls.Config
	UseHTTP2             bool
	UDPTimeout           time.Duration
	UDPKeepalivePeriod   time.Duration
	UDPInitialPacketSize uint16
	MTU                  uint32 // H: 0 is DefaultMTU
	ReconnectDelay       time.Duration
	// Mode is the HTTP version (ModeHTTP3, ModeHTTP2 or ModeAuto); empty follows UseHTTP2.
	Mode string
	// H2Endpoint is the HTTP/2 endpoint of ModeAuto (Endpoint is the HTTP/3 one).
	H2Endpoint net.Addr
	// OnConnected reports an endpoint that connected, and how long it took.
	OnConnected func(endpoint net.Addr, http2 bool, elapsed time.Duration)
	// NextEndpoint is asked for another endpoint after failed connects; nil keeps the endpoint.
	NextEndpoint func(failed net.Addr, http2 bool) net.Addr
	// TLSConfigFor is the TLS of the next connect of the HTTP version (the scanner's noise, a
	// server name); nil is TLSConfig. //H
	TLSConfigFor func(http2 bool) tls.Config //H
	// OnRejected reports a connect the server refused because of the device (IsRejected). //H
	OnRejected func(err error) //H
	// RefusedRetries is how many times a connect is made again at once when the server that
	// answered has no MASQUE (IsServerWithoutMASQUE); 0 is DefaultRefusedRetries, negative none. //H
	RefusedRetries int //H
	// Opener is sent before the QUIC Initial of each HTTP/3 connection (see Opener); the zero
	// value sends nothing. //H
	Opener Opener //H
	// DataCheck checks that packets flow on each leg once CONNECT-IP succeeds (see
	// DataCheckOptions); the zero value is off. //H
	DataCheck DataCheckOptions //H
	// StallTimeout drops a connection that carries packets out and none in for this long, and
	// leaves its endpoint (see h_stall.go); 0 is off. //H
	StallTimeout time.Duration //H
	// Handoff makes each HTTP/3 connection through a detour and then moves it to Dialer (see
	// HandoffOptions); the zero value is off. //H
	Handoff HandoffOptions //H
	// DisableConnectionID connects over HTTP/3 without a QUIC connection ID of this side (see
	// h_connection_id.go). //H
	DisableConnectionID bool //H
	// ConnectURI is the URI template of the CONNECT-IP request; DefaultConnectURI when empty.
	ConnectURI string
}

// DefaultConnectURI is the CONNECT-IP URI of Cloudflare's MASQUE servers.
const DefaultConnectURI = "https://cloudflareaccess.com"
