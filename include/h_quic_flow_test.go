//go:build with_quic

package include

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hiddify/dynbuf"
	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/hiddify/h2window"
	"github.com/sagernet/sing/common/memory"

	"github.com/stretchr/testify/require"
)

// Apps that stop reading hold little of a QUIC connection's memory on a small device, and do not stop the
// others: with Hysteria's fixed windows of 8 MB, three of them took all 20 MB of the connection.
func TestH_QUICPausedAppsDoNotStopTheOthers(t *testing.T) {
	testQUICPausedApps(t, false, 3, 1<<20)
}

// One that looks like Chrome's announces Chrome's 6 MB, and the server may send them. It is allowed no more
// before a stream is down to its own window.
func TestH_QUICLikeChrome(t *testing.T) {
	testQUICPausedApps(t, true, 2, 6<<20+64<<10)
}

// More of them than the memory has room for are ended, and only then.
func TestH_QUICLikeChromeManyPaused(t *testing.T) {
	testQUICPausedApps(t, true, 8, 6<<20+64<<10)
}

func testQUICPausedApps(t *testing.T, chrome bool, paused int, most int64) {
	defer func(enabled bool) { h2window.Enabled = enabled }(h2window.Enabled)
	h2window.Enabled = true
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"a.test"}, NotAfter: time.Now().Add(time.Hour)}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	config := &quic.Config{
		InitialStreamReceiveWindow: 8 << 20, MaxStreamReceiveWindow: 8 << 20,
		InitialConnectionReceiveWindow: 20 << 20, MaxConnectionReceiveWindow: 20 << 20,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{certificate}, PrivateKey: key}}, NextProtos: []string{"t"},
	}, config)
	require.NoError(t, err)
	defer listener.Close()
	sent := make(chan int64, paused)
	go func() {
		conn, err := listener.Accept(ctx)
		if err != nil {
			return
		}
		for {
			stream, err := conn.AcceptStream(ctx)
			if err != nil {
				return
			}
			go func() {
				var n int64
				paused := []byte{0}
				if _, err := io.ReadFull(stream, paused); err != nil {
					return
				}
				if paused[0] == 1 {
					stream.SetWriteDeadline(time.Now().Add(3 * time.Second))
				}
				for buffer := make([]byte, 32<<10); ; {
					written, err := stream.Write(buffer)
					if n += int64(written); err != nil {
						if paused[0] == 1 {
							sent <- n
						}
						return
					}
				}
			}()
		}
	}()
	config = config.Clone()
	config.ChromeParrot = chrome
	conn, err := quic.DialAddr(ctx, listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, ServerName: "a.test", NextProtos: []string{"t"}}, config)
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	open := func(paused byte) *quic.Stream {
		stream, err := conn.OpenStreamSync(ctx)
		require.NoError(t, err)
		_, err = stream.Write([]byte{paused})
		require.NoError(t, err)
		return stream
	}
	for range paused {
		open(1)
	}
	time.Sleep(300 * time.Millisecond) // they fill what they may
	reading := open(0)
	reading.SetReadDeadline(time.Now().Add(20 * time.Second))
	_, err = io.CopyN(io.Discard, reading, 32<<20)
	require.NoError(t, err, "the paused apps stopped the other one")
	for range paused {
		require.Less(t, <-sent, most, "a stream nobody reads holds little")
	}
}

// quicSmallMemory is a device with free bytes of memory, less what the windows take.
func quicSmallMemory(t *testing.T, free int64) {
	enabled := h2window.Enabled
	h2window.Enabled = true
	dynbuf.Shared.SetSource(func() (uint64, bool) { return uint64(max(1<<20, free-dynbuf.Shared.Used())), true })
	t.Cleanup(func() {
		h2window.Enabled = enabled
		dynbuf.Shared.SetSource(func() (uint64, bool) { return memory.Available(), memory.AvailableAvailable() })
	})
	require.Eventually(t, func() bool {
		dynbuf.Shared.Check()
		return dynbuf.Shared.Room() < free*3/4
	}, 20*time.Second, 50*time.Millisecond)
}

// quicSender answers every stream with as many bytes as the client asks for, and ends it.
func quicSender(t *testing.T, ctx context.Context) (*quic.Listener, *quic.Config) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"a.test"}, NotAfter: time.Now().Add(time.Hour)}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	config := &quic.Config{
		InitialStreamReceiveWindow: 8 << 20, MaxStreamReceiveWindow: 8 << 20,
		InitialConnectionReceiveWindow: 20 << 20, MaxConnectionReceiveWindow: 20 << 20,
	}
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{certificate}, PrivateKey: key}}, NextProtos: []string{"t"},
	}, config)
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				for {
					stream, err := conn.AcceptStream(ctx)
					if err != nil {
						return
					}
					go func() {
						var size [8]byte
						if _, err := io.ReadFull(stream, size[:]); err != nil {
							return
						}
						_, _ = stream.Write(make([]byte, binary.BigEndian.Uint64(size[:])))
						_ = stream.Close()
					}()
				}
			}()
		}
	}()
	config = config.Clone()
	config.ChromeParrot = true
	return listener, config
}

func quicDownload(t *testing.T, ctx context.Context, conn *quic.Conn, n uint64) *quic.Stream {
	stream, err := conn.OpenStreamSync(ctx)
	require.NoError(t, err)
	_, err = stream.Write(binary.BigEndian.AppendUint64(nil, n))
	require.NoError(t, err)
	return stream
}

// Downloads that came to their end and that nobody reads fill the connection's window as others do: they stop
// nobody either.
func TestH_QUICFinishedUnreadDoNotStopTheOthers(t *testing.T) {
	quicSmallMemory(t, 16<<20)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	listener, config := quicSender(t, ctx)
	conn, err := quic.DialAddr(ctx, listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, ServerName: "a.test", NextProtos: []string{"t"}}, config)
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	for range 24 {
		quicDownload(t, ctx, conn, 900<<10)
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(time.Second)
	reading := quicDownload(t, ctx, conn, 20<<20)
	require.NoError(t, reading.SetReadDeadline(time.Now().Add(25*time.Second)))
	n, err := io.Copy(io.Discard, reading)
	require.NoError(t, err)
	require.EqualValues(t, 20<<20, n)
}

// A network that is gone for two seconds leaves data behind a lost packet, which looks as if the app did not
// read: the download goes on afterwards.
func TestH_QUICOutageEndsNoDownload(t *testing.T) {
	quicSmallMemory(t, 4<<20)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	listener, config := quicSender(t, ctx)
	proxy := quicOutage(t, listener.Addr().(*net.UDPAddr))
	conn, err := quic.DialAddr(ctx, proxy, &tls.Config{InsecureSkipVerify: true, ServerName: "a.test", NextProtos: []string{"t"}}, config)
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	reading := quicDownload(t, ctx, conn, 8<<20) // slow with so little memory
	require.NoError(t, reading.SetReadDeadline(time.Now().Add(30*time.Second)))
	n, err := io.Copy(io.Discard, reading)
	require.NoError(t, err)
	require.EqualValues(t, 8<<20, n)
}

// quicOutage passes packets on with a delay of 50 ms. It loses the one after 3 MB, and all for two seconds once
// 600 KB more have come.
func quicOutage(t *testing.T, server *net.UDPAddr) string {
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	back, err := net.DialUDP("udp", nil, server)
	require.NoError(t, err)
	_ = front.SetReadBuffer(8 << 20)
	_ = back.SetReadBuffer(8 << 20)
	t.Cleanup(func() { front.Close(); back.Close() })
	var (
		client atomic.Pointer[net.UDPAddr]
		until  atomic.Int64
	)
	out := func() bool { return time.Now().UnixNano() < until.Load() }
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, addr, err := front.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			client.Store(addr)
			if !out() {
				_, _ = back.Write(buffer[:n])
			}
		}
	}()
	type packet struct {
		data []byte
		at   time.Time
	}
	line := make(chan packet, 1<<16)
	go func() {
		for p := range line {
			time.Sleep(time.Until(p.at))
			_, _ = front.WriteToUDP(p.data, client.Load())
		}
	}()
	go func() {
		defer close(line)
		var all int
		var lost, gone bool
		buffer := make([]byte, 2048)
		for {
			n, err := back.Read(buffer)
			if err != nil {
				return
			}
			all += n
			switch {
			case !lost && all > 3<<20:
				lost = true
			case !gone && all > 3<<20+600<<10:
				gone = true
				until.Store(time.Now().Add(2 * time.Second).UnixNano())
			case !out():
				line <- packet{bytes.Clone(buffer[:n]), time.Now().Add(50 * time.Millisecond)}
			}
		}
	}()
	return front.LocalAddr().String()
}
