//go:build with_grpc && with_utls

package v2ray

import (
	"context"
	gotls "crypto/tls"
	"io"
	"math/rand"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/hiddify/h2window"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type hGRPCEchoHandler struct{}

func (hGRPCEchoHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	bufio.Copy(conn, conn)
	conn.Close()
	onClose(nil)
}

// hWriteInPieces writes as the relay does: a gRPC server refuses a message of more than 4 MB.
func hWriteInPieces(conn net.Conn, data []byte) {
	for len(data) > 0 {
		n, err := conn.Write(data[:min(len(data), 32<<10)])
		if err != nil {
			return
		}
		data = data[n:]
	}
}

func hGRPCClient(t *testing.T, server net.Addr, certificate string, serviceName, fingerprint string) adapter.V2RayClientTransport {
	options := option.OutboundTLSOptions{Enabled: true, ServerName: "example.com", Certificate: []string{certificate}}
	if fingerprint != "" {
		options.UTLS = &option.OutboundUTLSOptions{Enabled: true, Fingerprint: fingerprint}
	}
	config, err := tls.NewClient(context.Background(), logger.NOP(), "example.com", options)
	require.NoError(t, err)
	client, err := NewGRPCClient(context.Background(), N.SystemDialer, M.SocksaddrFromNet(server), option.V2RayGRPCOptions{ServiceName: serviceName}, config)
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	return client
}

func hCertificate(t *testing.T) (gotls.Certificate, string, string) {
	key, certificate, err := tls.GenerateCertificate(nil, nil, time.Now, "example.com", time.Now().Add(time.Hour))
	require.NoError(t, err)
	pair, err := gotls.X509KeyPair(certificate, key)
	require.NoError(t, err)
	return pair, string(certificate), string(key)
}

// With a Chrome ClientHello the HTTP/2 of gRPC opens as Chrome's does. Any other gets grpc-go's.
func TestH_GRPCLooksLikeItsClientHello(t *testing.T) {
	pair, certificate, _ := hCertificate(t)
	listener, err := gotls.Listen("tcp", "127.0.0.1:0", &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{"h2"}})
	require.NoError(t, err)
	defer listener.Close()
	for _, test := range []struct {
		fingerprint string
		chromium    bool
	}{{"chrome", true}, {"edge", true}, {"firefox", false}, {"", false}} {
		client := hGRPCClient(t, listener.Addr(), certificate, "tun", test.fingerprint)
		go client.DialContext(context.Background())
		conn, err := listener.Accept()
		require.NoError(t, err)
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		_, err = io.ReadFull(conn, make([]byte, len(http2.ClientPreface)))
		require.NoError(t, err)
		framer := http2.NewFramer(conn, conn)
		framer.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
		require.NoError(t, framer.WriteSettings())
		var settings []http2.Setting
		var window uint32
		var headers *http2.MetaHeadersFrame
		for headers == nil {
			frame, err := framer.ReadFrame()
			require.NoError(t, err)
			switch frame := frame.(type) {
			case *http2.SettingsFrame:
				frame.ForeachSetting(func(setting http2.Setting) error {
					settings = append(settings, setting)
					return nil
				})
			case *http2.WindowUpdateFrame:
				window += frame.Increment
			case *http2.MetaHeadersFrame:
				headers = frame
			}
		}
		conn.Close()
		client.Close()
		require.Equal(t, "/tun/Tun", headers.PseudoValue("path"))
		if !test.chromium {
			require.Empty(t, settings, test.fingerprint)
			require.True(t, headers.Priority.IsZero())
			continue
		}
		require.Equal(t, []http2.Setting{{ID: 1, Val: 65536}, {ID: 2, Val: 0}, {ID: 4, Val: 6 << 20}, {ID: 6, Val: 262144}}, settings)
		require.EqualValues(t, 15<<20-65535, window)
		require.Equal(t, http2.PriorityParam{Exclusive: true, Weight: 219}, headers.Priority)
		var names []string
		for _, field := range headers.Fields {
			names = append(names, field.Name)
			if field.Name == "user-agent" {
				require.Contains(t, field.Value, "Chrome/")
			}
		}
		require.Equal(t, []string{":method", ":authority", ":scheme", ":path", "te", "user-agent", "content-type"}, names)
	}
}

// The client with Chrome's HTTP/2 against grpc-go's server, which is also Xray's.
func TestH_GRPCChromiumEcho(t *testing.T) {
	defer func() { h2window.Enabled = false }()
	_, certificate, key := hCertificate(t)
	config, err := tls.NewServer(context.Background(), log.NewNOPFactory().Logger(), option.InboundTLSOptions{Enabled: true, Certificate: []string{certificate}, Key: []string{key}})
	require.NoError(t, err)
	require.NoError(t, config.Start())
	defer config.Close()
	server, err := NewGRPCServer(context.Background(), log.NewNOPFactory().Logger(), option.V2RayGRPCOptions{ServiceName: "/my/path/Tun"}, config, hGRPCEchoHandler{})
	require.NoError(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go server.Serve(listener)
	defer server.Close()
	for _, limited := range []bool{false, true} {
		h2window.Enabled = limited
		client := hGRPCClient(t, listener.Addr(), certificate, "/my/path/Tun", "chrome")
		for range 3 { // echoes nobody reads
			conn, err := client.DialContext(context.Background())
			require.NoError(t, err)
			defer conn.Close()
			go hWriteInPieces(conn, make([]byte, 8<<20))
		}
		var wait sync.WaitGroup
		for i := range 60 {
			size := 1 + i*7919
			if i < 3 {
				size = 32 << 20
			}
			wait.Go(func() {
				conn, err := client.DialContext(context.Background())
				if err != nil {
					t.Error(err)
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(60 * time.Second))
				payload := make([]byte, size)
				rand.New(rand.NewSource(int64(i))).Read(payload)
				go func() {
					hWriteInPieces(conn, payload)
					N.CloseWrite(conn)
				}()
				reply, err := io.ReadAll(conn)
				if err != nil {
					t.Error(size, err)
				} else if string(reply) != string(payload) {
					t.Error(size, " bytes came back as ", len(reply))
				}
			})
		}
		wait.Wait()
		// VLESS closes the transport on a network change and goes on dialing through it
		require.NoError(t, client.Close())
		conn, err := client.DialContext(context.Background())
		require.NoError(t, err)
		_, err = conn.Write([]byte("ping"))
		require.NoError(t, err)
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		_, err = io.ReadFull(conn, make([]byte, 4))
		require.NoError(t, err)
		conn.Close()
	}
	unknown, err := hGRPCClient(t, listener.Addr(), certificate, "other", "chrome").DialContext(context.Background())
	require.NoError(t, err)
	defer unknown.Close()
	unknown.SetDeadline(time.Now().Add(10 * time.Second))
	_, err = unknown.Read(make([]byte, 1))
	require.ErrorContains(t, err, "unknown service other")
}
