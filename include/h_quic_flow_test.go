//go:build with_quic

package include

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/hiddify/h2window"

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
