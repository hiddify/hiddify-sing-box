//go:build with_utls && unix

package tls

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/finalmask"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const hGhostName = "shown.example.org"

func hDialMasked(t *testing.T, address net.Addr, masks ...option.FinalMaskItem) net.Conn {
	t.Helper()
	built, err := finalmask.Build(&option.FinalMaskOptions{TCP: masks})
	require.NoError(t, err)
	conn, err := built.DialContext(context.Background(), "tcp", M.SocksaddrFromNet(address), func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		return net.Dial(network, destination.String())
	}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	return conn
}

func hGhostMask(settings string) option.FinalMaskItem {
	return option.FinalMaskItem{Type: "ghost", Settings: []byte(settings)}
}

func hUTLSConfig(t *testing.T, fingerprint string, change func(*option.OutboundTLSOptions)) Config {
	t.Helper()
	options := option.OutboundTLSOptions{
		Enabled: true, ServerName: "real.example", Insecure: true,
		UTLS: &option.OutboundUTLSOptions{Enabled: true, Fingerprint: fingerprint},
	}
	if change != nil {
		change(&options)
	}
	config, err := NewUTLSClient(context.Background(), log.NewNOPFactory().Logger(), "real.example", options)
	require.NoError(t, err)
	return config
}

var hGhostFingerprints = []string{"chrome", "firefox", "safari", "ios", "edge", "android", "360", "qq", "random", "randomized"}

// The server drops the urgent bytes, and takes the handshake for the real name.
func TestH_GhostHandshake(t *testing.T) {
	address, names := hServeTLS(t)
	for _, fingerprint := range hGhostFingerprints {
		for name, change := range map[string]func(*option.OutboundTLSOptions){
			"plain": nil,
			"alpn":  func(o *option.OutboundTLSOptions) { o.ALPN = []string{"http/1.1"} },
			"padding": func(o *option.OutboundTLSOptions) {
				o.TLSTricks = &option.TLSTricksOptions{PaddingMode: "random", PaddingSize: "10-20"}
			},
		} {
			t.Run(fingerprint+"/"+name, func(t *testing.T) {
				if name == "padding" && (fingerprint == "randomized" || fingerprint == "random") {
					t.Skip("needs a fixed fingerprint")
				}
				// the server has to read each urgent byte before the next one comes: 5 ms were too few on a busy machine
				conn := hDialMasked(t, address, hGhostMask(`{"sni":"`+hGhostName+`","strict":true,"delay":50}`))
				client, err := ClientHandshake(context.Background(), conn, hUTLSConfig(t, fingerprint, change))
				require.NoError(t, err)
				_, err = client.Write([]byte("ping"))
				require.NoError(t, err)
				_, err = io.ReadFull(client, make([]byte, 4))
				require.NoError(t, err)
				require.Equal(t, "real.example", <-names)
			})
		}
	}
}

// A filter that counts the urgent bytes, as a socket with SO_OOBINLINE does, reads a whole ClientHello
// with the allowed name as its only server name, then an empty record.
func TestH_GhostShowsTheAllowedName(t *testing.T) {
	for _, fingerprint := range hGhostFingerprints {
		t.Run(fingerprint, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer listener.Close()
			conn := hDialMasked(t, listener.Addr(), hGhostMask(`{"sni":"`+hGhostName+`","strict":true,"delay":5}`))
			filter, err := listener.Accept()
			require.NoError(t, err)
			defer filter.Close()
			raw, _ := filter.(*net.TCPConn).SyscallConn()
			raw.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_OOBINLINE, 1) })
			require.NoError(t, err)
			config := hUTLSConfig(t, fingerprint, nil)
			go ClientHandshake(context.Background(), conn, config)
			filter.SetReadDeadline(time.Now().Add(10 * time.Second))
			require.Equal(t, []string{hGhostName}, hServerNames(t, hReadRecord(t, filter)))
			require.Equal(t, []byte{0x17, 3, 3, 0, 0}, hReadRecord(t, filter))
		})
	}
}

func hReadRecord(t *testing.T, conn io.Reader) []byte {
	t.Helper()
	record := make([]byte, 5)
	_, err := io.ReadFull(conn, record)
	require.NoError(t, err)
	record = append(record, make([]byte, binary.BigEndian.Uint16(record[3:]))...)
	_, err = io.ReadFull(conn, record[5:])
	require.NoError(t, err)
	return record
}

// hServerNames reads a ClientHello record strictly: every length has to fit.
func hServerNames(t *testing.T, record []byte) (names []string) {
	t.Helper()
	at := 5 + 4 + 2 + 32
	at += 1 + int(record[at])
	at += 2 + int(binary.BigEndian.Uint16(record[at:]))
	at += 1 + int(record[at])
	require.Equal(t, len(record), at+2+int(binary.BigEndian.Uint16(record[at:])))
	at += 2
	for at < len(record) {
		id, size := binary.BigEndian.Uint16(record[at:]), int(binary.BigEndian.Uint16(record[at+2:]))
		if id == 0 {
			names = append(names, string(record[at+9:at+4+size]))
		}
		at += 4 + size
	}
	require.Equal(t, len(record), at)
	return names
}

// A ClientHello that can not be hidden goes out as it is, or not at all when strict: here because a
// fragment mask cuts it, and because Go's TLS client has no fingerprint to shape.
func TestH_GhostNotPossible(t *testing.T) {
	address, _ := hServeTLS(t)
	fragment := option.FinalMaskItem{Type: "fragment", Settings: []byte(`{"packets":"tlshello","length":"50-100","delay":"0"}`)}
	for _, strict := range []string{"false", "true"} {
		mask := hGhostMask(`{"sni":"` + hGhostName + `","strict":` + strict + `}`)
		_, err := ClientHandshake(context.Background(), hDialMasked(t, address, fragment, mask), hUTLSConfig(t, "chrome", nil))
		goErr := tls.Client(hDialMasked(t, address, mask), &tls.Config{InsecureSkipVerify: true}).Handshake()
		if strict == "true" {
			require.ErrorContains(t, err, "strict")
			require.ErrorContains(t, goErr, "strict")
		} else {
			require.NoError(t, err)
			require.NoError(t, goErr)
		}
	}
}

// What comes after the ClientHello is written as it is, large writes too.
func TestH_GhostKeepsTheData(t *testing.T) {
	certificate, err := GenerateKeyPair(nil, nil, time.Now, "real.example")
	require.NoError(t, err)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{*certificate}})
	require.NoError(t, err)
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			io.Copy(conn, conn)
		}
	}()
	conn := hDialMasked(t, listener.Addr(), hGhostMask(`{"sni":"`+hGhostName+`","strict":true}`))
	client, err := ClientHandshake(context.Background(), conn, hUTLSConfig(t, "chrome", nil))
	require.NoError(t, err)
	sent := bytes.Repeat([]byte("0123456789"), 50000)
	go client.Write(sent)
	got := make([]byte, len(sent))
	_, err = io.ReadFull(client, got)
	require.NoError(t, err)
	require.Equal(t, sent, got)
}

// With ECH the server still opens the inner ClientHello, whose outer one ghost changed.
func TestH_GhostWithECH(t *testing.T) {
	keyPEM, certPEM, err := GenerateCertificate(nil, nil, time.Now, "example.org", time.Now().Add(time.Hour))
	require.NoError(t, err)
	echConfig, echKey, err := ECHKeygenDefault("cdn.example.net")
	require.NoError(t, err)
	logger := log.NewNOPFactory().Logger()
	server, err := NewServer(context.Background(), logger, option.InboundTLSOptions{
		Enabled: true, ServerName: "example.org",
		Certificate: []string{string(certPEM)}, Key: []string{string(keyPEM)},
		ECH: &option.InboundECHOptions{Enabled: true, Key: []string{echKey}},
	})
	require.NoError(t, err)
	require.NoError(t, server.Start())
	defer server.Close()
	for _, fingerprint := range []string{"chrome", "firefox", "safari"} {
		t.Run(fingerprint, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer listener.Close()
			conn := hDialMasked(t, listener.Addr(), hGhostMask(`{"sni":"`+hGhostName+`","strict":true,"delay":50}`))
			accepted, err := listener.Accept()
			require.NoError(t, err)
			defer accepted.Close()
			go ServerHandshake(context.Background(), accepted, server)
			client, err := NewClient(context.Background(), logger, "example.org", option.OutboundTLSOptions{
				Enabled: true, ServerName: "example.org", Insecure: true,
				UTLS: &option.OutboundUTLSOptions{Enabled: true, Fingerprint: fingerprint},
				ECH:  &option.OutboundECHOptions{Enabled: true, Config: []string{echConfig}},
			})
			require.NoError(t, err)
			tlsConn, err := ClientHandshake(context.Background(), conn, client)
			require.NoError(t, err)
			require.True(t, tlsConn.ConnectionState().ECHAccepted)
		})
	}
}
