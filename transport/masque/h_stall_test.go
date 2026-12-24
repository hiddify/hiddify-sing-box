//go:build with_gvisor

package masque

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/masque/connectip"
	"github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// hInternet is a local MASQUE server over HTTP/3 with an internet behind it: a resolver at 9.9.9.9
// and a web server at 192.0.2.1 that gives /<bytes>. QUIC stays alive whatever it does to the packets.
type hInternet struct {
	endpoint *net.UDPAddr
	// passBytes is how many bytes of packets each connection carries to the tunnel before it goes
	// silent; 0 is no end
	passBytes atomic.Int64
	silent    atomic.Bool // every connection is silent
	noDNS     atomic.Bool // the resolver does not answer
	status    atomic.Int32
	conns     atomic.Int32
	queries   atomic.Int32
}

func hNewInternet(t *testing.T) *hInternet {
	t.Helper()
	return hNewInternetIdle(t, 0)
}

// hNewInternetIdle is hNewInternet whose QUIC connections end after idleTimeout without a packet.
func hNewInternetIdle(t *testing.T, idleTimeout time.Duration) *hInternet {
	t.Helper()
	internet := &hInternet{}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	listener, err := quic.ListenEarly(udpConn, &tls.Config{
		Certificates: []tls.Certificate{hServerCertificate(t)},
		NextProtos:   []string{http3.NextProtoH3},
	}, &quic.Config{EnableDatagrams: true, InitialPacketSize: 1400, MaxIdleTimeout: idleTimeout}) // a tunnel's packet fits from the start
	require.NoError(t, err)
	server := &http3.Server{EnableDatagrams: true, Handler: http.HandlerFunc(internet.serve)}
	go server.ServeListener(listener)
	t.Cleanup(func() {
		server.Close()
		listener.Close()
		udpConn.Close()
	})
	internet.endpoint = udpConn.LocalAddr().(*net.UDPAddr)
	return internet
}

func (i *hInternet) serve(w http.ResponseWriter, r *http.Request) {
	conn, err := (&connectip.Proxy{}).Proxy(w, nil)
	if err != nil {
		return
	}
	conn.SetAllowAnyRoute(true)
	w.(http.Flusher).Flush()
	defer conn.Close()
	i.conns.Add(1)
	web, resolver := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("9.9.9.9")
	device, err := newStackDevice(DeviceOptions{Context: r.Context(), MTU: DefaultMTU, Address: []netip.Prefix{netip.PrefixFrom(web, 32), netip.PrefixFrom(resolver, 32)}})
	if err != nil {
		return
	}
	defer device.Close()
	listener, err := gonet.ListenTCP(device.stack, tcpip.FullAddress{NIC: tun.DefaultNIC, Addr: tun.AddressFromAddr(web), Port: 80}, header.IPv4ProtocolNumber)
	if err != nil {
		return
	}
	defer listener.Close()
	go http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status := i.status.Load(); status != 0 {
			w.WriteHeader(int(status))
			return
		}
		size, _ := strconv.Atoi(strings.Trim(r.URL.Path, "/"))
		_, _ = w.Write(make([]byte, size))
	}))
	dnsConn, err := gonet.DialUDP(device.stack, &tcpip.FullAddress{NIC: tun.DefaultNIC, Addr: tun.AddressFromAddr(resolver), Port: 53}, nil, header.IPv4ProtocolNumber)
	if err != nil {
		return
	}
	defer dnsConn.Close()
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, client, err := dnsConn.ReadFrom(buffer)
			if err != nil {
				return
			}
			i.queries.Add(1)
			query := new(mDNS.Msg)
			if i.noDNS.Load() || query.Unpack(buffer[:n]) != nil {
				continue
			}
			answer := new(mDNS.Msg).SetReply(query)
			record, _ := mDNS.NewRR(query.Question[0].Name + " 60 IN A " + web.String())
			answer.Answer = append(answer.Answer, record)
			content, _ := answer.Pack()
			_, _ = dnsConn.WriteTo(content, client)
		}
	}()
	packets := NewNetstackAdapter(device)
	go func() {
		var passed int64
		buffer := make([]byte, 2048)
		for {
			n, err := packets.ReadPacket(buffer)
			if err != nil {
				return
			}
			passed += int64(n)
			if limit := i.passBytes.Load(); i.silent.Load() || limit > 0 && passed > limit {
				continue
			}
			_, _ = conn.WritePacket(buffer[:n])
		}
	}()
	buffer := make([]byte, 2048)
	for {
		n, err := conn.ReadPacket(buffer)
		if err != nil {
			return
		}
		if buffer[0]>>4 == 4 && buffer[19] == 99 { // 192.0.2.99: a host that is not there, and no ICMP
			continue
		}
		_ = packets.WritePacket(buffer[:n])
	}
}

func hInternetTunnel(t *testing.T, internet *hInternet, edit func(options *TunnelOptions)) *Tunnel {
	t.Helper()
	options := TunnelOptions{
		Dialer:             N.SystemDialer,
		Address:            []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
		Endpoint:           internet.endpoint,
		TLSConfig:          hClientTLS(t),
		Mode:               ModeHTTP3,
		UDPKeepalivePeriod: time.Second,
		DataCheck:          DataCheckOptions{Resolvers: []netip.Addr{netip.MustParseAddr("9.9.9.9")}},
	}
	edit(&options)
	tunnel, err := NewTunnel(context.Background(), log.NewNOPFactory().NewLogger("masque"), options)
	require.NoError(t, err)
	t.Cleanup(func() { tunnel.Close() })
	return tunnel
}

func hGet(tunnel *Tunnel, size int) (int64, error) {
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return tunnel.DialContext(ctx, network, M.ParseSocksaddr(address))
		},
	}}
	response, err := client.Get("http://192.0.2.1/" + strconv.Itoa(size))
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	return io.Copy(io.Discard, response.Body)
}

// A connection that goes silent while QUIC stays alive is dropped after the stall timeout, and the
// tunnel moves to another endpoint, without waiting for failed connects.
func TestH_StallMovesToAnotherEndpoint(t *testing.T) {
	first, second := hNewInternet(t), hNewInternet(t)
	const timeout = time.Second
	var left atomic.Pointer[net.UDPAddr]
	tunnel := hInternetTunnel(t, first, func(options *TunnelOptions) {
		options.StallTimeout = timeout
		options.NextEndpoint = func(failed net.Addr, http2 bool) net.Addr {
			left.Store(failed.(*net.UDPAddr))
			return second.endpoint
		}
	})
	require.NoError(t, tunnel.Start(true))
	n, err := hGet(tunnel, 5000)
	require.NoError(t, err)
	require.EqualValues(t, 5000, n)
	require.Zero(t, second.conns.Load())

	first.silent.Store(true)
	start := time.Now()
	n, err = hGet(tunnel, 5000) // TCP sends again over the new connection
	require.NoError(t, err)
	require.EqualValues(t, 5000, n)
	require.GreaterOrEqual(t, time.Since(start), timeout)
	require.Equal(t, first.endpoint, left.Load())
	require.EqualValues(t, 1, first.conns.Load())
	require.EqualValues(t, 1, second.conns.Load())
	require.Positive(t, first.queries.Load(), "the watch asked before it gave the connection up")
	require.NoError(t, tunnel.LastError())
}

// A destination that does not answer is no stall: the watch's own queries come back, and are not
// handed to the tunnel's flows. An idle tunnel sends nothing.
func TestH_DeadDestinationIsNoStall(t *testing.T) {
	internet := hNewInternet(t)
	tunnel := hInternetTunnel(t, internet, func(options *TunnelOptions) { options.StallTimeout = 400 * time.Millisecond })
	require.NoError(t, tunnel.Start(true))
	require.Eventually(t, tunnel.IsConnected, 5*time.Second, 10*time.Millisecond)
	time.Sleep(time.Second)
	require.Zero(t, internet.queries.Load(), "an idle tunnel sends nothing")

	conn, err := tunnel.ListenPacket(context.Background(), M.ParseSocksaddr("192.0.2.99:9"))
	require.NoError(t, err)
	defer conn.Close()
	for range 15 {
		_, err = conn.WriteTo([]byte("anyone?"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.99:9")))
		require.NoError(t, err)
		time.Sleep(100 * time.Millisecond)
	}
	require.Positive(t, internet.queries.Load())
	require.EqualValues(t, 1, internet.conns.Load(), "still the first connection")
	require.True(t, tunnel.IsConnected())
}

// A network change forgets the stall: the old network said nothing about the new one.
func TestH_ResetForgetsStall(t *testing.T) {
	tunnel := &Tunnel{ctx: context.Background(), failures: map[bool]int{}, stalled: &connection{endpoint: &net.UDPAddr{Port: 1}}}
	tunnel.options.NextEndpoint = func(net.Addr, bool) net.Addr {
		t.Error("asked for another endpoint")
		return nil
	}
	tunnel.ResetConnection()
	tunnel.leaveStalled(context.Background())
}

func hDownloadOptions(options *TunnelOptions) {
	options.DataCheck.Enabled = true
	options.DataCheck.Answers = 2
	options.DataCheck.Timeout = 3 * time.Second
	options.DataCheck.Resend = 100 * time.Millisecond
	options.DataCheck.Download = 100 * 1024
	options.DataCheck.DownloadIdle = 500 * time.Millisecond
	options.DataCheck.DownloadURLs = []string{"http://download.test/{bytes}"}
}

// The check downloads before the leg counts as connected, and the leg works for the tunnel after it.
func TestH_DownloadCheckPasses(t *testing.T) {
	internet := hNewInternet(t)
	internet.passBytes.Store(1 << 30)
	tunnel := hInternetTunnel(t, internet, hDownloadOptions)
	require.NoError(t, tunnel.Start(true))
	n, err := hGet(tunnel, 200000)
	require.NoError(t, err)
	require.EqualValues(t, 200000, n)
	require.EqualValues(t, 1, internet.conns.Load())
	require.NoError(t, tunnel.LastError())
}

// A connection that passes DNS answers and stalls after 30 KB fails the check.
func TestH_DownloadCheckFindsStall(t *testing.T) {
	internet := hNewInternet(t)
	internet.passBytes.Store(30000)
	tunnel := hInternetTunnel(t, internet, hDownloadOptions)
	conn, err := tunnel.connect(tunnel.ctx)
	require.Nil(t, conn)
	require.ErrorContains(t, err, "the download stalled after")
	require.Equal(t, 1, tunnel.failures[false], "the endpoint is charged")

	tunnel.options.DataCheck.Download = 0 // the DNS answers alone pass it
	conn, err = tunnel.connect(tunnel.ctx)
	require.NoError(t, err)
	conn.close()
}

// A download server that refuses says nothing about the leg, which passes; one that fell silent
// meanwhile does not.
func TestH_DownloadCheckServerRefuses(t *testing.T) {
	internet := hNewInternet(t)
	internet.status.Store(http.StatusTooManyRequests)
	tunnel := hInternetTunnel(t, internet, hDownloadOptions)
	conn, err := tunnel.connect(tunnel.ctx)
	require.NoError(t, err)
	hExchange(t, conn.ipConn) // the check left no reader behind
	conn.close()

	tunnel.options.DataCheck.DownloadURLs = []string{"http://192.0.2.99/{bytes}"} // nothing there
	conn, err = tunnel.connect(tunnel.ctx)
	require.NoError(t, err)
	conn.close()

	internet.noDNS.Store(true)
	original := checkData
	t.Cleanup(func() { checkData = original })
	checkData = func(*Tunnel, context.Context, dataConn, func()) error { return nil }
	_, err = tunnel.connect(tunnel.ctx)
	require.ErrorContains(t, err, "nothing came back")
}

// The check ends with its context.
func TestH_DownloadCheckEndsWithContext(t *testing.T) {
	internet := hNewInternet(t)
	internet.passBytes.Store(30000)
	tunnel := hInternetTunnel(t, internet, func(options *TunnelOptions) {
		hDownloadOptions(options)
		options.DataCheck.DownloadIdle = time.Minute
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	hWithin(t, 3*time.Second, "the connect", func() {
		_, err := tunnel.connect(ctx)
		require.ErrorIs(t, err, context.DeadlineExceeded)
	})
	require.Zero(t, tunnel.failures[false])
}
