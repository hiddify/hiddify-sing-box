package masque

import (
	"context"
	stdtls "crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	tf "github.com/sagernet/sing-box/common/tlsfragment"
	"github.com/sagernet/sing-box/hiddify/edgescan"
	"github.com/sagernet/sing-box/hiddify/warpscan"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/masque"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestH_MASQUEServerNameParse(t *testing.T) {
	for raw, want := range map[string]string{
		"chatgpt.com.":       "chatgpt.com",
		" WWW.Example.COM ":  "www.example.com",
		"*.example.com":      "*.example.com",
		"my_host.example.io": "my_host.example.io",
	} {
		got, err := parseServerName(raw)
		require.NoError(t, err, raw)
		require.Equal(t, want, got)
	}
	for _, raw := range []string{"", "1.1.1.1", "2606:4700:103::1", "[2606:4700:103::1]", "https://x.com", "bad host!", "*.", "a..b.com", "*.1.1.1.1", "x.com:443", "-a.com", strings.Repeat("a", 64) + ".com"} {
		_, err := parseServerName(raw)
		require.Error(t, err, raw)
	}
}

func TestH_MASQUEServerNameValidate(t *testing.T) {
	// an old literal server_name is not checked: it keeps its meaning
	require.NoError(t, validateServerNames(option.MASQUEOutboundOptions{ServerName: "Odd Name"}))
	require.NoError(t, validateServerNames(option.MASQUEOutboundOptions{MASQUEConnectOptions: option.MASQUEConnectOptions{ServerNames: []string{"a.com", "*.b.com"}}}))
	require.Error(t, validateServerNames(option.MASQUEOutboundOptions{ServerName: "*.1.2.3.4"}))
	require.Error(t, validateServerNames(option.MASQUEOutboundOptions{MASQUEConnectOptions: option.MASQUEConnectOptions{ServerNames: []string{"a.com", "1.1.1.1"}}}))
	require.Error(t, validateServerNames(option.MASQUEOutboundOptions{MASQUEConnectOptions: option.MASQUEConnectOptions{ServerNameLabels: []string{"bad label"}}}))
	require.Error(t, validateServerNames(option.MASQUEOutboundOptions{MASQUEConnectOptions: option.MASQUEConnectOptions{ServerNames: []string{"*." + strings.Repeat(strings.Repeat("a", 60)+".", 4) + "com"}}}))
	// no SNI cannot be split at the SNI
	for _, tlsOptions := range []option.MASQUEOutboundTLSOptions{{DisableSNI: true, Fragment: true}, {DisableSNI: true, RecordFragment: true}} {
		err := validateServerNames(option.MASQUEOutboundOptions{MASQUEOutboundTLSOptions: tlsOptions})
		require.ErrorContains(t, err, "disable_sni")
	}
	require.NoError(t, validateServerNames(option.MASQUEOutboundOptions{MASQUEOutboundTLSOptions: option.MASQUEOutboundTLSOptions{DisableSNI: true}}))

	// a bad entry fails the outbound when it loads
	_, privateB64, _ := hECKeys(t)
	_, err := NewOutbound(context.Background(), nil, log.NewNOPFactory().NewLogger("masque"), "m", option.MASQUEOutboundOptions{
		Device:               &option.MASQUEDeviceOptions{PrivateKey: privateB64, IPv4: "172.16.0.2", EndpointV4: "162.159.198.2"},
		MASQUEConnectOptions: option.MASQUEConnectOptions{ServerNames: []string{"1.1.1.1"}},
	})
	require.ErrorContains(t, err, "server name 1.1.1.1")
}

func TestH_MASQUEServerNameWildcardRender(t *testing.T) {
	seen := map[string]bool{}
	for range 64 {
		name := renderServerName("*.example.com", defaultServerNameLabels)
		require.True(t, strings.HasSuffix(name, ".example.com"), name)
		label, _, _ := strings.Cut(name, ".")
		prefix, hex, found := strings.Cut(label, "-")
		require.True(t, found, name)
		require.Contains(t, defaultServerNameLabels, prefix)
		require.Len(t, hex, 4)
		require.True(t, isDomainName(name), name)
		seen[name] = true
	}
	require.Greater(t, len(seen), 1)
	require.True(t, strings.HasPrefix(renderServerName("*.example.com", []string{"media"}), "media-"))
	require.Equal(t, "a.com", renderServerName("a.com", nil))
}

// server_names are tried as noises with or without search_noise; an entry equal to server_name
// is dropped; without server_names the candidates are those of before.
func TestH_MASQUENoiseCandidatesServerNames(t *testing.T) {
	store := edgescan.OpenStore(nil, t.Name())
	scanner := &masqueScanner{book: store.Book(edgescan.KindWARPMASQUE), options: option.MASQUEOutboundOptions{
		Scanner:              &option.WARPScannerOptions{Enabled: true},
		ServerName:           "c.com",
		MASQUEConnectOptions: option.MASQUEConnectOptions{ServerNames: []string{"a.com", "*.b.com", "C.com.", "a.com"}},
	}}
	candidates := scanner.noiseCandidates("wifi")
	require.ElementsMatch(t, []string{"", "sni:a.com", "sni:*.b.com"}, candidates)
	scanner.options.Scanner.SearchNoise = true
	require.ElementsMatch(t, []string{"", "sni:a.com", "sni:*.b.com", "tgju", "speedtest"}, scanner.noiseCandidates("wifi"))
	scanner.options.ServerNames = nil
	scanner.options.Scanner.SearchNoise = false
	require.Equal(t, []string{""}, scanner.noiseCandidates("wifi"))
}

// The configured server name comes first more often than a server_names entry never tried on
// the network; one that got through comes first more often than the configured one.
func TestH_MASQUEServerNamesRated(t *testing.T) {
	store := edgescan.OpenStore(nil, t.Name())
	scanner := &masqueScanner{book: store.Book(edgescan.KindWARPMASQUE), options: option.MASQUEOutboundOptions{
		Scanner:              &option.WARPScannerOptions{Enabled: true},
		MASQUEConnectOptions: option.MASQUEConnectOptions{ServerNames: []string{"a.com"}},
	}}
	first := func() map[string]int {
		counts := map[string]int{}
		for range 400 {
			counts[scanner.noiseCandidates("wifi")[0]]++
		}
		return counts
	}
	counts := first()
	require.Greater(t, counts[""], counts["sni:a.com"])
	for range 3 {
		scanner.book.SettleMethods("wifi", warpscan.NoiseMethod("sni:a.com"), []string{warpscan.NoiseMethod("")}, time.Now())
	}
	counts = first()
	require.Greater(t, counts["sni:a.com"], counts[""])
}

// A wildcard sends a new name on each connect and probe; an exact name keeps its config.
func TestH_MASQUENoiseWildcardPerConnect(t *testing.T) {
	noises := newMASQUENoises(nil, hMASQUETLS(t))
	noises.use(false, "sni:*.b.com")
	first, second := noises.TLSConfig(false).ServerName(), noises.TLSConfig(false).ServerName()
	require.True(t, strings.HasSuffix(first, ".b.com"), first)
	require.True(t, strings.HasSuffix(second, ".b.com"), second)
	noises.use(true, "sni:a.com")
	require.Same(t, noises.TLSConfig(true), noises.TLSConfig(true))
	require.Equal(t, "a.com", noises.TLSConfig(true).ServerName())
	require.Equal(t, defaultServerName, noises.config("").ServerName())

	differs := false
	for range 16 {
		differs = differs || noises.TLSConfig(false).ServerName() != first
	}
	require.True(t, differs)
}

// A wildcard server_name without the scanner is rendered on each connect; a fixed one with no
// server_names installs nothing (the old behaviour).
func TestH_MASQUEServerNameRotation(t *testing.T) {
	ctx, logger := context.Background(), log.NewNOPFactory().Logger()
	base := hMASQUETLS(t)
	require.False(t, newServerNameRotation(ctx, logger, newMASQUENoises(nil, base), option.MASQUEOutboundOptions{}).needed())

	wildcard := base.Clone()
	wildcard.SetServerName("*.w.com")
	rotation := newServerNameRotation(ctx, logger, newMASQUENoises(nil, wildcard), option.MASQUEOutboundOptions{MASQUEConnectOptions: option.MASQUEConnectOptions{ServerNameLabels: []string{"x"}}})
	require.True(t, rotation.needed())
	require.True(t, strings.HasPrefix(rotation.noises.TLSConfig(false).ServerName(), "x-"))

	rotation = newServerNameRotation(ctx, logger, newMASQUENoises(nil, base), option.MASQUEOutboundOptions{MASQUEConnectOptions: option.MASQUEConnectOptions{ServerNames: []string{"a.com", "b.com"}}})
	require.True(t, rotation.needed())
	endpoint := &net.UDPAddr{Port: 443}
	var names []string
	for range 3 {
		require.Nil(t, rotation.NextEndpoint(endpoint, false), "the endpoint is kept")
		names = append(names, rotation.noises.TLSConfig(false).ServerName())
	}
	require.Equal(t, []string{"a.com", "b.com", defaultServerName}, names)
	require.Equal(t, defaultServerName, rotation.noises.TLSConfig(true).ServerName(), "per HTTP version")
}

// A saved server_names noise is reused while the entry is listed, and dropped once it is not.
func TestH_MASQUELastWayServerName(t *testing.T) {
	scanner := &masqueScanner{options: option.MASQUEOutboundOptions{MASQUEConnectOptions: option.MASQUEConnectOptions{ServerNames: []string{"a.com"}}}}
	require.True(t, scanner.offersNoise("sni:a.com"))
	require.False(t, scanner.offersNoise("sni:z.com"))
	require.False(t, scanner.offersNoise("speedtest"), "a preset without search_noise")
	scanner.options.ServerNames = nil
	require.False(t, scanner.offersNoise("sni:a.com"))
}

// hFirstRecord reads the first TLS record a client sends to a TCP listener.
func hFirstRecord(t *testing.T, listener net.Listener) []byte {
	conn, err := listener.Accept()
	require.NoError(t, err)
	defer conn.Close()
	header := make([]byte, 5)
	_, err = io.ReadFull(conn, header)
	require.NoError(t, err)
	body := make([]byte, binary.BigEndian.Uint16(header[3:]))
	_, err = io.ReadFull(conn, body)
	require.NoError(t, err)
	return append(header, body...)
}

// disable_sni sends no server name over HTTP/2 and HTTP/3; the key pin still fails a wrong key.
func TestH_MASQUENoSNIClientHello(t *testing.T) {
	_, privateB64, publicPEM := hECKeys(t)
	device := &Config{PrivateKey: privateB64, EndpointPubKey: publicPEM}
	for _, disable := range []bool{false, true} {
		options := option.MASQUEOutboundOptions{ServerName: "front.example.com", MASQUEOutboundTLSOptions: option.MASQUEOutboundTLSOptions{DisableSNI: disable}}
		config, err := warpTLS(context.Background(), log.NewNOPFactory().Logger(), options, device)
		require.NoError(t, err)

		// HTTP/2
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		records := make(chan []byte, 1)
		go func() { records <- hFirstRecord(t, listener) }()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, err = warpscan.MASQUEProbe(N.SystemDialer, config, true)(ctx, listener.Addr().(*net.TCPAddr).AddrPort())
		cancel()
		require.Error(t, err)
		record := <-records
		listener.Close()
		serverName := tf.IndexTLSServerName(record)
		if disable {
			require.Nil(t, serverName)
		} else {
			require.NotNil(t, serverName)
			require.Equal(t, "front.example.com", serverName.ServerName)
		}

		// HTTP/3: the server sees the name of the ClientHello; its key is not the pinned one
		names := make(chan string, 1)
		packetConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		quicListener, err := quic.Listen(packetConn, &stdtls.Config{
			GetConfigForClient: func(hello *stdtls.ClientHelloInfo) (*stdtls.Config, error) {
				names <- hello.ServerName
				return nil, nil
			},
			Certificates: []stdtls.Certificate{hServerCertificate(t)},
			NextProtos:   []string{http3.NextProtoH3},
		}, &quic.Config{EnableDatagrams: true})
		require.NoError(t, err)
		go func() {
			conn, err := quicListener.Accept(context.Background())
			if err == nil {
				<-conn.Context().Done()
			}
		}()
		ctx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
		_, err = warpscan.MASQUEProbe(N.SystemDialer, config, false)(ctx, packetConn.LocalAddr().(*net.UDPAddr).AddrPort())
		cancel()
		require.Error(t, err, "the pinned key differs")
		got := <-names
		quicListener.Close()
		packetConn.Close()
		if disable {
			require.Empty(t, got)
		} else {
			require.Equal(t, "front.example.com", got)
		}
	}
}

// hServerCertificate is a self-signed certificate of another key than the pinned one.
func hServerCertificate(t *testing.T) stdtls.Certificate {
	t.Helper()
	key, _, _ := hECKeys(t)
	chain, err := masque.GenerateCert(key, &key.PublicKey)
	require.NoError(t, err)
	return stdtls.Certificate{Certificate: chain, PrivateKey: key}
}
