package h2window

import (
	"net"
	"sync"
	"time"
)

// A connection measures the round trip once, when it opens. When others fill the line at that
// moment the time is that of the queue, seconds instead of 100 ms, and windows sized by it keep the
// queue full. So the shortest one of a server's connections is used for all of them.

const (
	rttForgotten = 10 * time.Minute // the network may be another one by then
	rttServers   = 64
)

type serverRTT struct {
	least time.Duration
	at    time.Time
}

var (
	rttAccess sync.Mutex
	rtts      = make(map[string]serverRTT)
)

// leastRTT is the shortest round trip to the server of conn, after one that took measured.
func leastRTT(conn net.Conn, measured time.Duration) time.Duration {
	addr := conn.RemoteAddr()
	if addr == nil {
		return measured
	}
	server, now := addr.String(), time.Now()
	rttAccess.Lock()
	defer rttAccess.Unlock()
	known, ok := rtts[server]
	if ok && known.least < measured && now.Sub(known.at) < rttForgotten {
		return known.least
	}
	if !ok && len(rtts) >= rttServers {
		clear(rtts)
	}
	rtts[server] = serverRTT{measured, now}
	return measured
}
