package finalmask

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const sniFragmentName = "blocked.example.com"

func sniFragmentConnOver(t *testing.T, settings string, under net.Conn) net.Conn {
	t.Helper()
	masks, err := Build(parseOptions(t, `{"tcp":[{"type":"sni-fragment","settings":`+settings+`}]}`))
	require.NoError(t, err)
	conn, err := wrapTCP(masks, under)
	require.NoError(t, err)
	return conn
}

func TestH_FinalMaskSNIFragment(t *testing.T) {
	hello := clientHelloRecord(t, sniFragmentName)
	nameEnd := bytes.Index(hello, []byte(sniFragmentName)) + len(sniFragmentName)
	// followed by the first bytes after the hello, as early data would be
	sent := append(append([]byte(nil), hello...), "tail"...)
	for settings, longest := range map[string]int{
		`{}`:                               10,
		`{"length":1,"maxSplit":1000}`:     1,
		`{"length":"3-7"}`:                 7,
		`{"length":"5000-9000"}`:           5000, // longer than the hello: the name is cut all the same
		`{"length":1,"maxSplit":2}`:        nameEnd,
		`{"length":"1-2000","maxSplit":9}`: 2000,
	} {
		for range 200 {
			recorder := &writeRecorder{}
			conn := sniFragmentConnOver(t, settings, recorder)
			n, err := conn.Write(sent)
			require.NoError(t, err)
			require.Equal(t, len(sent), n)
			writes := recorder.recorded()
			require.Equal(t, sent, bytes.Join(writes, nil), settings)
			require.Equal(t, sent[nameEnd:], writes[len(writes)-1], "the rest goes in one write")
			limit := 128
			switch settings {
			case `{"length":1,"maxSplit":1000}`:
				limit = 1000
			case `{"length":1,"maxSplit":2}`:
				limit = 2
			case `{"length":"1-2000","maxSplit":9}`:
				limit = 9
			}
			require.LessOrEqual(t, len(writes)-1, limit, settings)
			for _, write := range writes[:len(writes)-1] {
				require.LessOrEqual(t, len(write), longest, settings)
				require.NotContains(t, string(write), sniFragmentName, settings)
			}
			_, err = conn.Write(hello)
			require.NoError(t, err)
			require.Len(t, recorder.recorded(), len(writes)+1, "only the first write is cut")
		}
	}
}

func TestH_FinalMaskSNIFragmentBudget(t *testing.T) {
	built, err := (&SNIFragmentMask{Delay: Int32Range{From: 5, To: 20}, MaxDelay: 100}).BuildTcpmask()
	require.NoError(t, err)
	mask := built.(*sniFragmentTcpmask)
	sum := func(delays []time.Duration) (total time.Duration) {
		for _, delay := range delays {
			require.Positive(t, delay)
			total += delay
		}
		return
	}
	for count := 1; count < 500; count++ {
		require.LessOrEqual(t, sum(mask.delays(count)), 100*time.Millisecond)
	}
	require.Greater(t, sum(mask.delays(200)), 99*time.Millisecond, "the budget is used")
	for _, delay := range mask.delays(5) {
		require.GreaterOrEqual(t, delay, 5*time.Millisecond, "under the budget nothing is shortened")
	}

	recorder := &writeRecorder{}
	conn := sniFragmentConnOver(t, `{"length":1,"delay":50,"maxDelay":60}`, recorder)
	start := time.Now()
	_, err = conn.Write(clientHelloRecord(t, sniFragmentName))
	require.NoError(t, err)
	require.Greater(t, len(recorder.recorded()), 20)
	require.GreaterOrEqual(t, time.Since(start), 55*time.Millisecond)
	require.Less(t, time.Since(start), time.Second) // 50 ms each would be over a second
}

func TestH_FinalMaskSNIFragmentPassesOthers(t *testing.T) {
	hello := clientHelloRecord(t, sniFragmentName)
	nameless := clientHelloRecord(t, "192.0.2.1") // Go sends no server name for an IP address
	badName := append([]byte(nil), hello...)
	badName[bytes.Index(hello, []byte(sniFragmentName))-2] = 0xff // the length of the name
	for name, first := range map[string][]byte{
		"not TLS":         []byte("GET / HTTP/1.1\r\n\r\n"),
		"no server name":  nameless,
		"incomplete":      hello[:len(hello)-1],
		"bad name length": badName,
		"short":           {0x16},
	} {
		t.Run(name, func(t *testing.T) {
			recorder := &writeRecorder{}
			conn := sniFragmentConnOver(t, `{"delay":1000}`, recorder)
			n, err := conn.Write(first)
			require.NoError(t, err)
			require.Equal(t, len(first), n)
			require.Equal(t, [][]byte{first}, recorder.recorded())
		})
	}
	for _, settings := range []string{`{"length":0}`, `{"length":"0-5"}`, `{"delay":-1}`, `{"maxDelay":-1}`, `{"maxSplit":1}`, `{"maxSplit":-1}`} {
		_, err := Build(parseOptions(t, `{"tcp":[{"type":"sni-fragment","settings":`+settings+`}]}`))
		require.ErrorContains(t, err, "sni-fragment", settings)
	}
}

// A pause ends at once with the connection and with its write deadline.
func TestH_FinalMaskSNIFragmentInterrupted(t *testing.T) {
	hello := clientHelloRecord(t, sniFragmentName)
	for name, interrupt := range map[string]struct {
		do   func(net.Conn)
		want error
	}{
		"close":              {func(conn net.Conn) { conn.Close() }, net.ErrClosed},
		"deadline":           {func(conn net.Conn) { conn.SetDeadline(time.Now()) }, os.ErrDeadlineExceeded},
		"write deadline":     {func(conn net.Conn) { conn.SetWriteDeadline(time.Now()) }, os.ErrDeadlineExceeded},
		"deadline to expire": {func(conn net.Conn) { conn.SetWriteDeadline(time.Now().Add(20 * time.Millisecond)) }, os.ErrDeadlineExceeded},
	} {
		t.Run(name, func(t *testing.T) {
			client, server := net.Pipe()
			defer server.Close()
			go io.Copy(io.Discard, server)
			conn := sniFragmentConnOver(t, `{"delay":60000,"maxDelay":600000}`, client)
			defer conn.Close()
			result := make(chan error, 1)
			go func() {
				n, err := conn.Write(hello)
				if n == 0 || n >= len(hello) {
					err = errors.New("the bytes sent are not counted")
				}
				result <- err
			}()
			time.Sleep(50 * time.Millisecond)
			interrupt.do(conn)
			select {
			case err := <-result:
				require.ErrorIs(t, err, interrupt.want)
			case <-time.After(5 * time.Second):
				t.Fatal("the write still waits")
			}
		})
	}
}

type failingConn struct {
	writeRecorder
	left int
}

func (c *failingConn) Write(p []byte) (int, error) {
	if len(p) > c.left {
		return c.left, io.ErrClosedPipe
	}
	c.left -= len(p)
	return len(p), nil
}

func TestH_FinalMaskSNIFragmentPartialWrite(t *testing.T) {
	conn := sniFragmentConnOver(t, `{"length":4}`, &failingConn{left: 10})
	n, err := conn.Write(clientHelloRecord(t, sniFragmentName))
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.Equal(t, 10, n)
}

// A real handshake with its certificate check, data both ways, and the answer after a half-close.
func TestH_FinalMaskSNIFragmentHandshake(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{sniFragmentName}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	require.NoError(t, err)
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		content, _ := io.ReadAll(conn) // answers only once the client has half-closed
		conn.Write(content)
	}()
	raw, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	masked := sniFragmentConnOver(t, `{"length":"1-5","delay":"1-5"}`, raw)
	defer masked.Close()
	masked.SetDeadline(time.Now().Add(10 * time.Second))
	conn := tls.Client(masked, &tls.Config{ServerName: sniFragmentName, RootCAs: roots})
	content := bytes.Repeat([]byte("application data "), 10000)
	_, err = conn.Write(content)
	require.NoError(t, err)
	require.NoError(t, conn.CloseWrite())
	require.NoError(t, masked.(interface{ CloseWrite() error }).CloseWrite())
	answer, err := io.ReadAll(conn)
	require.NoError(t, err)
	require.Equal(t, content, answer)
}
