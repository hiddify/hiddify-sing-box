package box_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/include"

	"github.com/stretchr/testify/require"
)

// hConnectProxy is an HTTP proxy that opens a connection to slowPort after delay, and none to it
// while it stalls.
type hConnectProxy struct {
	port  int
	delay time.Duration
	stall atomic.Bool
	used  atomic.Int32 // the connections to other ports
}

func hStartConnectProxy(t *testing.T, slowPort string, delay time.Duration) *hConnectProxy {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	proxy := &hConnectProxy{port: listener.Addr().(*net.TCPAddr).Port, delay: delay}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				reader := bufio.NewReader(conn)
				request, err := http.ReadRequest(reader)
				if err != nil {
					return
				}
				if strings.HasSuffix(request.Host, ":"+slowPort) {
					if proxy.stall.Load() {
						return
					}
					time.Sleep(proxy.delay)
				} else {
					proxy.used.Add(1)
				}
				remote, err := net.Dial("tcp", request.Host)
				if err != nil {
					return
				}
				defer remote.Close()
				fmt.Fprint(conn, "HTTP/1.1 200 OK\r\n\r\n")
				go func() {
					io.Copy(remote, reader)
					remote.Close()
				}()
				io.Copy(conn, remote)
			}()
		}
	}()
	return proxy
}

// A connection opened right after start, on a server that faster ones replace, goes on: keep top
// puts the server to rest and the group no longer sees it. It goes on being tested, and once it
// stops working its connection is closed, at rest too.
func TestH_ConnectionLivesAsLongAsItsServer(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	link, err := url.Parse(server.URL)
	require.NoError(t, err)
	echo := hEchoServer(t).String()

	var tags, outbounds []string
	var proxies []*hConnectProxy
	for i := range 4 {
		delay := 600 * time.Millisecond
		if i > 0 {
			delay = time.Duration(150+5*i) * time.Millisecond
		}
		proxy := hStartConnectProxy(t, link.Port(), delay)
		proxies = append(proxies, proxy)
		tags = append(tags, fmt.Sprintf(`"p%d"`, i))
		outbounds = append(outbounds, fmt.Sprintf(`{"type":"http","tag":"p%d","lazy":true,"server":"127.0.0.1","server_port":%d}`, i, proxy.port))
	}
	mixed := hFreeTCPPort(t)
	ctx := include.Context(context.Background())
	instance, err := box.New(box.Options{Context: ctx, Options: hParseOptions(t, ctx, fmt.Sprintf(`{
	"log": {"level": "error"},
	"inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": %d}],
	"outbounds": [{"type": "balancer", "tag": "lowest", "strategy": "lowest-delay", "interrupt_exist_connections": true, "outbounds": [%s]}, %s],
	"route": {"final": "lowest"},
	"experimental": {"monitoring": {"urls": ["%s"], "ipinfo_url": "http://127.0.0.1:1/", "interval": "3s", "keep_top": {"count": 2}}}
}`, mixed, strings.Join(tags, ","), strings.Join(outbounds, ","), server.URL))})
	require.NoError(t, err)
	t.Cleanup(func() { instance.Close() })
	require.NoError(t, instance.Start())

	conn, err := net.Dial("tcp", fmt.Sprint("127.0.0.1:", mixed))
	require.NoError(t, err)
	defer conn.Close()
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echo, echo)
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode)
	echoes := func() bool {
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write([]byte("x")); err != nil {
			return false
		}
		_, err := reader.ReadByte()
		return err == nil
	}

	require.True(t, echoes())
	require.EqualValues(t, 1, proxies[0].used.Load(), "it went through the first server")

	monitor := monitoring.Get(ctx)
	require.Eventually(t, func() bool { return monitor.Parked("p0") }, 10*time.Second, 50*time.Millisecond, "faster ones are kept")
	for start := time.Now(); time.Since(start) < 5*time.Second; time.Sleep(100 * time.Millisecond) {
		require.True(t, echoes(), "its server works")
	}
	proxies[0].stall.Store(true)
	require.Eventually(t, func() bool { return !echoes() }, 15*time.Second, 100*time.Millisecond, "its server stopped working")
}
