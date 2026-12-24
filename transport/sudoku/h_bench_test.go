package sudoku

import (
	"context"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type hVariant struct {
	name string
	edit func(cfg *ProtocolConfig)
}

var hVariants = []hVariant{
	{"plain", func(cfg *ProtocolConfig) {}},
	{"packed", func(cfg *ProtocolConfig) { cfg.EnablePureDownlink = false }},
	{"stream", func(cfg *ProtocolConfig) { cfg.DisableHTTPMask = false; cfg.HTTPMaskMode = "stream" }},
	{"poll", func(cfg *ProtocolConfig) { cfg.DisableHTTPMask = false; cfg.HTTPMaskMode = "poll" }},
	{"ws", func(cfg *ProtocolConfig) { cfg.DisableHTTPMask = false; cfg.HTTPMaskMode = "ws" }},
}

// hStartPair starts a server that hands every session to handle, and returns a client of it.
func hStartPair(tb testing.TB, edit func(cfg *ProtocolConfig), handle func(*ServerSession)) *Client {
	tb.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(tb, err)
	tb.Cleanup(func() { listener.Close() })
	config := *DefaultConfig()
	config.Key = "hiddify-test-key"
	config.ServerAddress = listener.Addr().String()
	config.DisableHTTPMask = true
	edit(&config)
	serverConfig, clientConfig := config, config
	serverTables, err := NewServerTablesWithCustomPatterns(ServerAEADSeed(config.Key), "prefer_entropy", "", nil)
	require.NoError(tb, err)
	clientTables, err := NewClientTablesWithCustomPatterns(ClientAEADSeed(config.Key), "prefer_entropy", "", nil)
	require.NoError(tb, err)
	serverConfig.Table, clientConfig.Table = serverTables[0], clientTables[0]
	tunnelServer := NewHTTPMaskTunnelServer(&serverConfig)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				handshakeConn, handshakeConfig, done, err := tunnelServer.WrapConn(conn)
				if done || err != nil {
					return
				}
				secured, meta, err := ServerHandshake(handshakeConn, handshakeConfig)
				if err != nil {
					conn.Close()
					return
				}
				session, err := ReadServerSession(secured, meta)
				if err != nil {
					secured.Close()
					return
				}
				handle(session)
			}()
		}
	}()
	client, err := NewClient(ClientOptions{Dialer: N.SystemDialer, Config: clientConfig})
	require.NoError(tb, err)
	tb.Cleanup(client.Close)
	return client
}

func BenchmarkH_Transfer(b *testing.B) {
	const block = 256 * 1024
	for _, variant := range hVariants {
		b.Run("up/"+variant.name, func(b *testing.B) {
			client := hStartPair(b, variant.edit, func(session *ServerSession) {
				buffer := make([]byte, 32*1024)
				for total := 0; ; {
					n, err := session.Conn.Read(buffer)
					if err != nil {
						return
					}
					for total += n; total >= block; total -= block {
						session.Conn.Write([]byte{1})
					}
				}
			})
			conn, err := client.DialContext(context.Background(), "tcp", M.ParseSocksaddr("192.0.2.1:80"))
			require.NoError(b, err)
			defer conn.Close()
			chunk, ack := make([]byte, 16*1024), make([]byte, 1)
			b.SetBytes(block)
			b.ReportAllocs()
			for b.Loop() {
				for range block / len(chunk) {
					if _, err = conn.Write(chunk); err != nil {
						b.Fatal(err)
					}
				}
				if _, err = io.ReadFull(conn, ack); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("down/"+variant.name, func(b *testing.B) {
			client := hStartPair(b, variant.edit, func(session *ServerSession) {
				chunk, request := make([]byte, 16*1024), make([]byte, 1)
				for {
					if _, err := io.ReadFull(session.Conn, request); err != nil {
						return
					}
					for range block / len(chunk) {
						if _, err := session.Conn.Write(chunk); err != nil {
							return
						}
					}
				}
			})
			conn, err := client.DialContext(context.Background(), "tcp", M.ParseSocksaddr("192.0.2.1:80"))
			require.NoError(b, err)
			defer conn.Close()
			buffer := make([]byte, 32*1024)
			b.SetBytes(block)
			b.ReportAllocs()
			for b.Loop() {
				if _, err = conn.Write([]byte{1}); err != nil {
					b.Fatal(err)
				}
				for total := 0; total < block; {
					n, err := conn.Read(buffer)
					if err != nil {
						b.Fatal(err)
					}
					total += n
				}
			}
		})
	}
}

func BenchmarkH_Datagram(b *testing.B) {
	client := hStartPair(b, hVariants[0].edit, func(session *ServerSession) { io.Copy(session.Conn, session.Conn) })
	conn, err := client.DialContext(context.Background(), "udp", M.ParseSocksaddr("192.0.2.1:53"))
	require.NoError(b, err)
	defer conn.Close()
	packetConn := NewUoTPacketConn(conn)
	payload, buffer := make([]byte, 1200), make([]byte, 2048)
	address := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
	b.ReportAllocs()
	for b.Loop() {
		if _, err = packetConn.WriteTo(payload, address); err != nil {
			b.Fatal(err)
		}
		if _, _, err = packetConn.ReadFrom(buffer); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkH_Table(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := NewClientTablesWithCustomPatterns("hiddify-test-key", "prefer_entropy", "", nil); err != nil {
			b.Fatal(err)
		}
	}
}

func hHeap() uint64 {
	var stats runtime.MemStats
	for range 3 { // a sync.Pool is emptied by the second collection
		runtime.GC()
	}
	runtime.ReadMemStats(&stats)
	return stats.HeapAlloc + stats.StackInuse
}

// hIdleBytes returns what one open connection costs, both ends together, after it echoed 256 KiB.
func hIdleBytes(tb testing.TB, variant hVariant) uint64 {
	const count = 40
	client := hStartPair(tb, variant.edit, func(session *ServerSession) {
		buffer := make([]byte, 16*1024) // counted too, the same on both sides of a comparison
		io.CopyBuffer(struct{ io.Writer }{session.Conn}, struct{ io.Reader }{session.Conn}, buffer)
	})
	use := func() net.Conn {
		conn, err := client.DialContext(context.Background(), "tcp", M.ParseSocksaddr("192.0.2.1:80"))
		require.NoError(tb, err)
		payload := make([]byte, 16*1024)
		for range 16 {
			_, err = conn.Write(payload)
			require.NoError(tb, err)
			_, err = io.ReadFull(conn, payload)
			require.NoError(tb, err)
		}
		return conn
	}
	defer use().Close() // what is made only once is not counted
	before := hHeap()
	for range count {
		defer use().Close()
	}
	time.Sleep(300 * time.Millisecond)
	return (hHeap() - before) / count
}

func BenchmarkH_IdleMemory(b *testing.B) {
	for _, variant := range hVariants {
		b.Run(variant.name, func(b *testing.B) {
			var bytes uint64
			for b.Loop() {
				bytes = hIdleBytes(b, variant)
			}
			b.ReportMetric(float64(bytes), "B/conn")
		})
	}
}
