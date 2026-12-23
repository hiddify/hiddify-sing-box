package warpscan

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/common/wholepacket"
	"github.com/sagernet/sing-box/hiddify/edgescan"
	qtls "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
)

// Cloudflare's WARP MASQUE endpoints, as measured: over QUIC only the first two addresses of
// each family answer, over HTTP/2 the whole ranges do (but not the first address); both accept
// the same ports.
var (
	MASQUEPorts     = []uint16{443, 500, 1701, 4443, 4500, 8095, 8443}
	MASQUEQUICCIDRs = []netip.Prefix{
		netip.MustParsePrefix("162.159.198.1/32"),
		netip.MustParsePrefix("162.159.198.2/32"),
		netip.MustParsePrefix("2606:4700:103::1/128"),
		netip.MustParsePrefix("2606:4700:103::2/128"),
	}
	MASQUEHTTP2CIDRs = []netip.Prefix{
		netip.MustParsePrefix("162.159.198.0/24"),
		netip.MustParsePrefix("2606:4700:103::/64"),
	}
)

// masqueProbes is how many MASQUE probes run at once, of all the outbounds together, on each HTTP
// version. HTTP/3 has two addresses, 14 targets with their ports, and a filter that sees a burst
// of QUIC handshakes to them blocks the route for minutes, for other clients too
// (hiddify-core#271). In the reporter's test eight proxies with one probe each connected, and one
// whole scan at once did not. The scanner's concurrency option overrides it.
const masqueProbes = 4

var masqueLimits = map[bool]*ProbeLimit{
	false: edgescan.NewProbeLimit(masqueProbes),
	true:  edgescan.NewProbeLimit(masqueProbes),
}

// MASQUELimit is the limit of the probes of the HTTP version that reach the network directly. The
// versions have one each: they are other servers, and one that is blocked must not hold up the
// other.
func MASQUELimit(useHTTP2 bool) *ProbeLimit {
	return masqueLimits[useHTTP2]
}

// MASQUEOpener is the hook of the MASQUE opener (the packets sent before the QUIC Initial, see
// the opener option of the masque outbound) in the HTTP/3 probe: it sends them on conn, the
// probe's own socket, to destination, before the probe's QUIC handshake, and returns the conn
// the handshake goes on with (conn itself, or one that wraps it, to send the opener again or
// read its answers). The probe must send what the tunnel sends, so that an opener that gets the
// probe through gets the tunnel through.
type MASQUEOpener func(ctx context.Context, conn net.PacketConn, destination *net.UDPAddr) (net.PacketConn, error)

// MASQUEProbe probes with the handshake the MASQUE tunnel starts with: QUIC with its TLS
// configuration, or TLS over TCP when it uses HTTP/2. It sends no opener.
func MASQUEProbe(dialer N.Dialer, tlsConfig aTLS.Config, useHTTP2 bool) Probe {
	return MASQUEProbeWithOpener(dialer, tlsConfig, useHTTP2, nil)
}

// MASQUEProbeWithOpener is MASQUEProbe with opener before each HTTP/3 handshake; nil sends none.
// HTTP/2 has no opener.
func MASQUEProbeWithOpener(dialer N.Dialer, tlsConfig aTLS.Config, useHTTP2 bool, opener MASQUEOpener) Probe {
	if useHTTP2 {
		h2Config := tlsConfig.Clone()
		h2Config.SetNextProtos([]string{"h2"})
		return func(ctx context.Context, addrPort netip.AddrPort) (time.Duration, error) {
			start := time.Now()
			conn, err := dialer.DialContext(ctx, N.NetworkTCP, M.SocksaddrFromNetIP(addrPort))
			if err != nil {
				return 0, err
			}
			defer conn.Close()
			tlsConn, err := aTLS.ClientHandshake(ctx, conn, h2Config)
			if err != nil {
				return 0, err
			}
			tlsConn.Close()
			return time.Since(start), nil
		}
	}
	return func(ctx context.Context, addrPort netip.AddrPort) (time.Duration, error) {
		start := time.Now()
		packetConn, err := dialer.ListenPacket(ctx, M.SocksaddrFromNetIP(addrPort))
		if err == nil {
			packetConn = wholepacket.Wrap(packetConn)
		}
		if err != nil {
			return 0, err
		}
		defer packetConn.Close()
		destination := M.SocksaddrFromNetIP(addrPort).UDPAddr()
		if opener != nil {
			// the opener hook: what goes before the QUIC Initial, on the probe's socket
			opened, err := opener(ctx, packetConn, destination)
			if err != nil {
				return 0, err
			}
			if opened != packetConn {
				defer opened.Close()
			}
			packetConn = opened
			start = time.Now() // the opener's wait for its answer is no part of the handshake time
		}
		conn, err := qtls.Dial(ctx, bufio.NewBindPacketConn(packetConn, destination), tlsConfig, &quic.Config{
			// as the tunnel: Cloudflare refuses the handshake of a client without QUIC datagrams
			EnableDatagrams: true,
		}, nil)
		if err != nil {
			return 0, err
		}
		conn.CloseWithError(0, "")
		return time.Since(start), nil
	}
}
