//go:build with_gvisor

package masque

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/masque/connectip"
	"github.com/sagernet/sing-tun/gtcpip/header"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// A connection over IPv6 announces the small MSS until the path has brought full-size segments,
// and its own MSS from then on.
func TestH_NarrowPathLowersMSS(t *testing.T) {
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	listener, err := quic.ListenEarly(udpConn, &tls.Config{
		Certificates: []tls.Certificate{hServerCertificate(t)},
		NextProtos:   []string{http3.NextProtoH3},
	}, &quic.Config{EnableDatagrams: true, InitialPacketSize: 1400, DisablePathMTUDiscovery: true})
	require.NoError(t, err)
	announced, widen := make(chan uint16, 64), make(chan struct{})
	server := &http3.Server{EnableDatagrams: true, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&connectip.Proxy{}).Proxy(w, nil)
		if err != nil {
			return
		}
		conn.SetAllowAnyRoute(true)
		w.(http.Flusher).Flush()
		defer conn.Close()
		go func() {
			select {
			case <-widen:
			case <-r.Context().Done():
				return
			}
			for range wideDatagrams {
				packet := make([]byte, wideDatagram)
				header.IPv6(packet).Encode(&header.IPv6Fields{
					PayloadLength: wideDatagram - header.IPv6MinimumSize, TransportProtocol: header.UDPProtocolNumber,
					HopLimit: 64, SrcAddr: hMSSDestination, DstAddr: hMSSSource,
				})
				_, _ = conn.WritePacket(packet)
			}
		}()
		buffer := make([]byte, 2048)
		for {
			n, err := conn.ReadPacket(buffer)
			if err != nil {
				return
			}
			if packet := buffer[:n]; packet[0]>>4 == 6 && packet[6] == 6 {
				if mss := findMSS(header.TCP(packet[header.IPv6MinimumSize:]).Options()); mss != nil {
					announced <- binary.BigEndian.Uint16(mss)
				}
			}
		}
	})}
	go server.ServeListener(listener)
	t.Cleanup(func() {
		server.Close()
		listener.Close()
		udpConn.Close()
	})
	tunnel, err := NewTunnel(context.Background(), log.NewNOPFactory().Logger(), TunnelOptions{
		Dialer:    N.SystemDialer,
		Address:   []netip.Prefix{netip.PrefixFrom(hMSSSource, 128)},
		Endpoint:  udpConn.LocalAddr().(*net.UDPAddr),
		TLSConfig: hClientTLS(t),
		MTU:       1400,
	})
	require.NoError(t, err)
	require.NoError(t, tunnel.Start(true))
	defer tunnel.Close()
	mss := func() uint16 {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go tunnel.DialContext(ctx, "tcp", M.SocksaddrFrom(hMSSDestination, 443))
		select {
		case value := <-announced:
			return value
		case <-time.After(5 * time.Second):
			return 0 // no SYN
		}
	}
	require.EqualValues(t, narrowMSS, mss())
	close(widen)
	require.Eventually(t, func() bool { return mss() == 1400-header.IPv6MinimumSize-header.TCPMinimumSize }, 5*time.Second, 50*time.Millisecond)
}
