package fakehost

import (
	"bytes"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// sink keeps what is written to it.
type sink struct {
	net.Conn
	bytes.Buffer
	writes int
}

func (s *sink) Write(b []byte) (int, error) { s.writes++; return s.Buffer.Write(b) }
func (s *sink) Read([]byte) (int, error)    { return 0, io.EOF }
func (s *sink) Close() error                { return nil }

// The cases are those of GFW-knocker's Xray-core (proxy/freedom/fakehost_test.go).
func TestH_Rewriter(t *testing.T) {
	get := "GET /a?b=c HTTP/1.1\r\nHost: real.example\r\nX: y\r\n\r\n"
	getOut := "GET http://real.example/a?b=c HTTP/1.1\r\nHost: other.example\r\nX: y\r\n\r\n"
	upgrade := "GET /ws HTTP/1.1\r\nHost: real.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
	upgradeOut := "GET http://real.example/ws HTTP/1.1\r\nHost: other.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
	post := func(target, host, body string) string {
		return "POST " + target + " HTTP/1.1\r\nhost: " + host + "\r\nContent-Length: 49\r\n\r\n" + body
	}
	chunked := func(target, host string) string {
		return "POST " + target + " HTTP/1.1\r\nHost: " + host + "\r\nTransfer-Encoding: chunked\r\n\r\n" +
			"31;x=y\r\n" + get + "\r\n1\r\nz\r\n0\r\nTrailer: 1\r\n\r\n"
	}
	require.Len(t, get, 49)
	noHost := "GET / HTTP/1.0\r\n\r\n"
	large := "PUT /l HTTP/1.1\r\nHost: real.example\r\nContent-Length: 30000\r\n\r\n" + strings.Repeat("a", 30000)
	largeOut := strings.Replace(strings.Replace(large, "PUT /l", "PUT http://real.example/l", 1), "Host: real", "Host: other", 1)
	for _, c := range []struct{ name, in, out string }{
		{"get", get, getOut},
		{"several", get + get + get, getOut + getOut + getOut},
		{"port", strings.Replace(get, "real.example", "real.example:8080", 1), strings.Replace(getOut, "real.example", "real.example:8080", 1)},
		{"absolute", "GET http://real.example/a HTTP/1.1\r\nHost: real.example\r\n\r\n", "GET http://real.example/a HTTP/1.1\r\nHost: other.example\r\n\r\n"},
		{"asterisk", "OPTIONS * HTTP/1.1\r\nHost: real.example\r\n\r\n", "OPTIONS http://real.example HTTP/1.1\r\nHost: other.example\r\n\r\n"},
		{"request in a body", post("/p", "real.example", get) + get, post("http://real.example/p", "other.example", get) + getOut},
		{"request in a chunk", chunked("/c", "real.example") + get, chunked("http://real.example/c", "other.example") + getOut},
		{"request after an upgrade", upgrade + get + "\x00\x01", upgradeOut + get + "\x00\x01"},
		{"large body", large + get, largeOut + getOut},
		{"no host", noHost + get, noHost + getOut},
		{"incomplete head", get + "GET /b HTTP/1.1\r\nHost: re", getOut + "GET /b HTTP/1.1\r\nHost: re"},
		{"incomplete chunk size", strings.TrimSuffix(chunked("/c", "real.example"), "\r\nTrailer: 1\r\n\r\n"), strings.TrimSuffix(chunked("http://real.example/c", "other.example"), "\r\nTrailer: 1\r\n\r\n")},
		{"tls", "\x16\x03\x01\x02\x00" + get, "\x16\x03\x01\x02\x00" + get},
		{"http2", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"},
		{"not http", "GET something else\r\n\r\n" + get, "GET something else\r\n\r\n" + get},
		{"bad length", strings.Replace(post("/p", "real.example", get), "49", "-1", 1), strings.Replace(post("http://real.example/p", "other.example", get), "49", "-1", 1)},
		{"bad chunk", "POST /c HTTP/1.1\r\nHost: real.example\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n" + get, "POST http://real.example/c HTTP/1.1\r\nHost: other.example\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n" + get},
		{"endless head", "GET /" + strings.Repeat("a", maxRequestHead), "GET /" + strings.Repeat("a", maxRequestHead)},
		{"empty", "", ""},
	} {
		for _, size := range []int{1, 2, 7, 1000, 8192, len(c.in) + 1} {
			out := new(sink)
			conn := NewConn(out, Options{Host: "other.example"})
			for in := c.in; in != ""; {
				n := min(size, len(in))
				written, err := conn.Write([]byte(in[:n]))
				require.NoError(t, err)
				require.Equal(t, n, written)
				in = in[n:]
			}
			require.NoError(t, conn.CloseWrite())
			require.Equal(t, c.out, out.String(), "%s, %d bytes at a time", c.name, size)
		}
	}
	out := new(sink)
	_, err := NewConn(out, Options{Host: "other.example"}).Write([]byte(large))
	require.NoError(t, err)
	require.Equal(t, 1, out.writes, "a head and its body stay together")
}
