package route

import (
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// hSlowPeer reads want and answers only after wait; served counts the requests it took.
func hSlowPeer(want int, wait time.Duration, answer string, served *atomic.Int32) func() (net.Conn, error) {
	return func() (net.Conn, error) {
		local, remote := net.Pipe()
		go func() {
			defer remote.Close()
			if _, err := io.ReadFull(remote, make([]byte, want)); err != nil {
				return
			}
			served.Add(1)
			if wait < 0 {
				io.Copy(io.Discard, remote)
				return
			}
			time.Sleep(wait)
			remote.Write([]byte(answer))
			io.Copy(io.Discard, remote)
		}()
		return local, nil
	}
}

func hShortFirstByteTimeout(t *testing.T) time.Duration {
	timeout := hIPv6FirstByteTimeout
	hIPv6FirstByteTimeout = 50 * time.Millisecond
	t.Cleanup(func() { hIPv6FirstByteTimeout = timeout })
	return hIPv6FirstByteTimeout
}

// A slow answer to something that may not be done twice, or that is too long to be said again, is waited for: the
// request goes out once, and the app gets the answer.
func TestH_IPv6FallbackSendsAnOrderOnce(t *testing.T) {
	timeout := hShortFirstByteTimeout(t)
	for name, request := range map[string]string{
		"post":       "POST /order HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2\r\n\r\nhi",
		"unknown":    "hello",
		"long hello": "\x16\x03\x01\x00\x10\x01" + strings.Repeat("x", hIPv6ReplayLimit),
	} {
		t.Run(name, func(t *testing.T) {
			var v6, v4 atomic.Int32
			dialer := &hIPv6TestDialer{v6: hSlowPeer(len(request), 4*timeout, "world", &v6), domain: hSlowPeer(len(request), 0, "twice", &v4)}
			answer, err, observed, _ := hRunIPv6Connection(t, dialer, "example.com", request)
			require.NoError(t, err)
			require.Equal(t, "world", answer)
			require.EqualValues(t, 1, v6.Load())
			require.Zero(t, v4.Load())
			require.Equal(t, []bool{true}, observed)
		})
	}
}

// What may be said twice goes to IPv4 when IPv6 is silent, and IPv4 may take its time.
func TestH_IPv6FallbackWaitsForASlowAnswer(t *testing.T) {
	timeout := hShortFirstByteTimeout(t)
	for name, request := range map[string]string{
		"hello": "\x16\x03\x01\x00\x10\x01hello",
		"get":   "GET /poll HTTP/1.1\r\nHost: example.com\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			var v6, v4 atomic.Int32
			dialer := &hIPv6TestDialer{v6: hSlowPeer(len(request), -1, "", &v6), domain: hSlowPeer(len(request), 4*timeout, "world", &v4)}
			answer, err, observed, _ := hRunIPv6Connection(t, dialer, "example.com", request)
			require.NoError(t, err)
			require.Equal(t, "world", answer)
			require.EqualValues(t, 1, v4.Load())
			require.Empty(t, observed, "a slow destination says nothing about the exit")
		})
	}
	// an exit whose IPv6 leads nowhere: IPv4 answers the hello at once, and the exit is known by that
	hello := "\x16\x03\x01\x00\x10\x01hello"
	dialer := &hIPv6TestDialer{v6: hSlowPeer(len(hello), -1, "", new(atomic.Int32)), domain: hPeer(hello, "world")}
	hIPv6FirstByteTimeout = 500 * time.Millisecond // time for the answer
	answer, err, observed, _ := hRunIPv6Connection(t, dialer, "example.com", hello)
	require.NoError(t, err)
	require.Equal(t, "world", answer)
	require.Equal(t, []bool{false}, observed)
}

func TestH_SafeToRepeat(t *testing.T) {
	for request, safe := range map[string]bool{
		"":                                  true,
		"\x16\x03\x01\x00\x10\x01x":         true,
		"\x17\x03\x03\x00\x10xxxx":          false,
		"GET / HTTP/1.1\r\nHost: a\r\n\r\n": true,
		"HEAD / HTTP/1.1\r\nHo":             true,
		"GET / HTTP/1.1\r\n\r\nPOST / HTTP/1.1\r\n\r\n": false,
		"POST / HTTP/1.1\r\n\r\n":                       false,
		"DELETE /order HTTP/1.1\r\n\r\n":                false,
		"SSH-2.0-x\r\n":                                 false,
	} {
		require.Equal(t, safe, hSafeToRepeat([]byte(request)), "%q", request)
	}
}

// A write that the destination does not take holds up neither the download nor the end of the connection, before the
// first answer and after it.
func TestH_IPv6SwapperHeldWrite(t *testing.T) {
	for _, settled := range []bool{false, true} {
		target, far := net.Pipe()
		swapper := newHIPv6Swapper(target, hIPv6ReplayLimit)
		if settled {
			swapper.settle()
		}
		written := make(chan struct{})
		go func() {
			defer close(written)
			swapper.Write([]byte("held")) // nobody reads it
		}()
		require.Eventually(t, func() bool { return swapper.spoke() }, 5*time.Second, time.Millisecond)
		done := make(chan struct{})
		go func() {
			defer close(done)
			go far.Write([]byte("down"))
			got := make([]byte, 4)
			_, err := io.ReadFull(swapper, got)
			if err == nil && string(got) == "down" {
				swapper.Close()
				<-written
			}
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("held up by the write, settled: ", settled)
		}
		_, err := far.Write(nil)
		require.Error(t, err, "not closed")
		far.Close()
	}
}
