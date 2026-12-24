package masque

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/hiddify/h2frame" //H
	"github.com/sagernet/sing-box/transport/masque/connectip"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/http2"
)

type (
	DialContext  func(ctx context.Context, network, address string) (net.Conn, error)
	ListenPacket func(network string, address string) (net.PacketConn, error)
)

func ConnectTunnel(ctx context.Context, dialer N.Dialer, tlsConfig aTLS.Config, quicConfig *quic.Config, connectUri string, endpoint net.Addr, useHTTP2 bool) (net.PacketConn, *http3.Transport, *connectip.Conn, *http.Response, error) {
	template := uritemplate.MustNew(connectUri)
	additionalHeaders := http.Header{
		"User-Agent": []string{""},
	}
	if useHTTP2 {
		h2Endpoint, ok := endpoint.(*net.TCPAddr)
		if !ok || h2Endpoint == nil {
			return nil, nil, nil, nil, errors.New("missing HTTP/2 TCP endpoint")
		}
		h2Headers := additionalHeaders.Clone()
		h2Headers.Set("cf-connect-proto", "cf-connect-ip")
		h2Headers.Set("pq-enabled", "false")
		h2Client, err := newHTTP2Client(dialer, tlsConfig, h2Endpoint, connectUri)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("failed to create HTTP/2 client: %w", err)
		}
		ipConn, rsp, err := connectip.DialH2(ctx, h2Client, template, h2Headers)
		err = statusFromResponse(rsp, err) //H: the answer's status, for IsRejected and the retries
		if err != nil {
			if strings.Contains(err.Error(), "tls: access denied") {
				return nil, nil, nil, nil, errors.New("login failed! Please double-check if your tls key and cert is enrolled in the Cloudflare Access service")
			}
			return nil, nil, nil, nil, fmt.Errorf("failed to dial connect-ip over HTTP/2: %w", err)
		}
		ipConn.SetAllowAnyRoute(true) //H: WARP announces no routes
		return nil, nil, ipConn, rsp, nil
	}
	quicEndpoint, ok := endpoint.(*net.UDPAddr)
	if !ok || quicEndpoint == nil {
		return nil, nil, nil, nil, errors.New("missing HTTP/3 UDP endpoint")
	}
	quicAddr := quicEndpoint.AddrPort()                                     //H: net.IPv4 gives ::ffff:a.b.c.d, and a proxy sent there gets no answer
	quicAddr = netip.AddrPortFrom(quicAddr.Addr().Unmap(), quicAddr.Port()) //H: so dial plain IPv4, as warpscan does
	quicEndpoint = net.UDPAddrFromAddrPort(quicAddr)
	udpConn, err := dialer.ListenPacket(ctx, M.SocksaddrFromNetIP(quicEndpoint.AddrPort()))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	udpConn = WholePacketConn(udpConn) //H: a full QUIC packet was cut off through Shadowsocks
	conn, err := dialQUIC(             //H: a handoff keeps the connection to move it (h_handoff.go)
		ctx,
		bufio.NewBindPacketConn(udpConn, quicEndpoint),
		tlsConfig,
		quicConfig,
		nil,
	)
	var rejection *tls.ECHRejectionError //H: as in newHTTP2Client, once without ECH when the peer rejects it
	if errors.As(err, &rejection) {
		conn, err = dialQUIC(ctx, bufio.NewBindPacketConn(udpConn, quicEndpoint), withoutECH(tlsConfig), quicConfig, nil) //H: a copy: other dials share the config
	}
	if err != nil {
		_ = udpConn.Close() //H: the caller gets no conn to close; the refused retries would leak one per try
		return nil, nil, nil, nil, err
	}
	measurePath(ctx, conn) //H: smaller TCP segments over IPv6 until the path is known to be wide (h_narrow_path.go)
	tr := &http3.Transport{
		EnableDatagrams: true,
		AdditionalSettings: map[uint64]uint64{
			// official client still sends this out as well, even though
			// it's deprecated, see https://datatracker.ietf.org/doc/draft-ietf-masque-h3-datagram/00/
			// SETTINGS_H3_DATAGRAM_00 = 0x0000000000000276
			// https://github.com/cloudflare/quiche/blob/7c66757dbc55b8d0c3653d4b345c6785a181f0b7/quiche/src/h3/frame.rs#L46
			0x276: 1,
		},
		DisableCompression: true,
	}
	hconn := tr.NewClientConn(conn)
	request, err := connectip.NewRequest(ctx, template) //H
	if err != nil {                                     //H
		_ = tr.Close()                     //H
		_ = conn.CloseWithError(0, "")     //H
		return udpConn, nil, nil, nil, err //H
	} //H
	request.SetProtocol("cf-connect-ip")           //H
	request.SetIgnoreExtendedConnect(true)         //H
	request.SetAllowAnyRoute(true)                 //H: WARP announces no routes
	maps.Copy(request.Header(), additionalHeaders) //H
	answered := closeUnanswered(ctx, conn)         //H: connect-ip-go waits for the answer without the context
	ipConn, rsp, err := connectip.NewClientConn(hconn).Dial(request)
	err = statusFromResponse(rsp, err)       //H: the answer's status, for IsRejected and the retries
	if endErr := answered(); endErr != nil { //H: conn is closed, also when the answer came just then
		err = endErr //H
	} //H
	if err != nil {
		_ = tr.Close()
		_ = conn.CloseWithError(0, "connect-ip dial failed")
		if strings.Contains(err.Error(), "tls: access denied") {
			return udpConn, nil, nil, nil, errors.New("login failed! Please double-check if your tls key and cert is enrolled in the Cloudflare Access service")
		}
		return udpConn, nil, nil, nil, fmt.Errorf("failed to dial connect-ip: %w", err)
	}
	err = ipConn.AdvertiseRoute([]connectip.IPRoute{
		{
			IPProtocol: 0,
			StartIP:    netip.AddrFrom4([4]byte{}),
			EndIP:      netip.AddrFrom4([4]byte{255, 255, 255, 255}),
		},
		{
			IPProtocol: 0,
			StartIP:    netip.AddrFrom16([16]byte{}),
			EndIP: netip.AddrFrom16([16]byte{
				255, 255, 255, 255,
				255, 255, 255, 255,
				255, 255, 255, 255,
				255, 255, 255, 255,
			}),
		},
	})
	if err != nil {
		_ = tr.Close()                                              //H: the QUIC connection stayed open, with its keepalives
		_ = conn.CloseWithError(0, "connect-ip route not accepted") //H
		return udpConn, nil, nil, nil, err
	}
	return udpConn, tr, ipConn, rsp, nil
}

func newHTTP2Client(dialer N.Dialer, baseTLSConfig aTLS.Config, endpoint *net.TCPAddr, connectURI string) (*http.Client, error) {
	if endpoint == nil {
		return nil, errors.New("missing HTTP/2 endpoint")
	}
	tlsConfig := baseTLSConfig.Clone()
	tlsConfig.SetNextProtos([]string{"h2"})
	conns := &http2Conns{}                                                          //H: closed with the tunnel (h_http2_conn.go)
	dialTLS := func(ctx context.Context, tlsConfig aTLS.Config) (net.Conn, error) { //H: the config to dial with
		conn, err := dialer.DialContext(ctx, "tcp", M.SocksaddrFrom(endpoint.AddrPort().Addr().Unmap(), endpoint.AddrPort().Port())) //H: plain IPv4 through a detour too, as for HTTP/3
		if err != nil {
			return nil, err
		}
		if err = conns.add(conn); err != nil { //H
			return nil, err //H
		} //H
		tlsConn, err := tlsConfig.Client(conn)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if err = tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return tlsConn, nil
	}
	return &http.Client{
		Transport: &http2Transport{conns: conns, RoundTripper: &http2.Transport{ //H
			DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
				conn, err := dialTLS(ctx, tlsConfig)
				var rejection *tls.ECHRejectionError
				if errors.As(err, &rejection) {
					// The peer does not accept the offered ECH config (WARP does not). Drop it and
					// retry once rather than failing the tunnel, with a copy: dials run at once. //H
					conn, err = dialTLS(ctx, withoutECH(tlsConfig)) //H
				}
				if err != nil { //H
					return nil, err //H
				} //H
				return h2frame.NewConn(conn), nil //H: the tunnel held an upload buffer of up to 512 KB
			},
		}},
	}, nil
}
