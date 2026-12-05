package monitoring

import (
	"context"
	"net"
	"net/url"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// testsByConnection reports whether out is tested by opening a connection rather than by the URL
// test: it sends every connection to one fixed target (adapter.FixedTargeter) and no group lists
// it, so it serves only as the detour of what runs in front of it. A URL test through it reaches
// that target, a SOCKS or SSH server, which closes the connection at the HTTP request: it failed
// with EOF however well the tunnel worked. One that a group lists is URL tested still: a group
// sends any connection through it, which works only when the target is an HTTP server. //H
func (m *OutboundMonitoring) testsByConnection(state *outboundState) bool {
	if !adapter.HasFixedTarget(state.outbound) {
		return false
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	for _, group := range state.groupTags {
		if group != "" { // "" is the group of every outbound
			return false
		}
	}
	return true
}

// connectionTest opens a connection through out, to its fixed target, and closes it: the delay is
// how long that took. The tunnel's own status says why it fails, for example that no resolver
// passed its test. What runs through it is URL tested on its own, and that test is the one that
// measures the whole path. //H
func (m *OutboundMonitoring) connectionTest(parent context.Context, tag string, out adapter.Outbound, testURL string, timeout time.Duration) (adapter.URLTestHistory, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	start := time.Now()
	conn, err := out.DialContext(ctx, N.NetworkTCP, urlDestination(testURL)) // the destination is not used
	his := adapter.URLTestHistory{Time: time.Now()}
	if err != nil {
		his.Delay = TimeoutDelay
		m.logger.Warn("MONITORING result ", tag, ": failed to open a connection to its fixed target: ", err)
		return his, err
	}
	_ = conn.Close()
	his.Delay = uint16(min(max(time.Since(start).Milliseconds(), 1), int64(TimeoutDelay)-1)) // 0 is untested
	m.logger.Info("MONITORING result ", tag, ": ", his.Delay, " ms to open a connection to its fixed target")
	return his, nil
}

// urlDestination is the host and port of a test URL.
func urlDestination(testURL string) M.Socksaddr {
	u, err := url.Parse(testURL)
	if err != nil {
		return M.Socksaddr{}
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return M.ParseSocksaddr(net.JoinHostPort(u.Hostname(), port))
}
