package h2window

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// A connection measures the round trip once, when it opens. When others fill the line at that
// moment the time is that of the queue, seconds instead of 100 ms, and windows sized by it keep the
// queue full. So then the shortest one known of the server is used. One measured while the line was quiet
// is right by itself, and replaces it: the network may have changed, from Wi-Fi to a slower mobile one, and
// with a round trip that is too short no window would grow.

const (
	rttForgotten = 10 * time.Minute // the network may be another one by then
	rttServers   = 64
	// quietTraffic is what all connections may carry during a measurement for the line to count as quiet.
	quietTraffic = 64 << 10
)

type serverRTT struct {
	least time.Duration
	at    time.Time
}

var (
	rttAccess sync.Mutex
	rtts      = make(map[string]serverRTT)
	traffic   atomic.Int64 // sent and received on all connections
)

// leastRTT is the round trip to count with for the server of conn, after one that took measured, on a quiet
// line or not.
func leastRTT(conn net.Conn, measured time.Duration, quiet bool) time.Duration {
	addr := conn.RemoteAddr()
	if addr == nil {
		return measured
	}
	server, now := addr.String(), time.Now()
	rttAccess.Lock()
	defer rttAccess.Unlock()
	known, ok := rtts[server]
	if ok && !quiet && known.least < measured && now.Sub(known.at) < rttForgotten {
		return known.least
	}
	if !ok && len(rtts) >= rttServers {
		clear(rtts)
	}
	rtts[server] = serverRTT{measured, now}
	return measured
}
