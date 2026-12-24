package masque

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// The stall watch: a filter can let a connection work for a while and then drop what follows, with
// nothing closed. The tunnel noticed only when QUIC gave up (its idle timeout, 30 seconds or more,
// and never while ACKs still came), or not at all over HTTP/2, and then dialed the same endpoint,
// whose handshake works. With StallTimeout set, a connection that carries packets out and none in
// for that long is dropped, and its endpoint left for another one.
//
// Silence alone proves nothing: a packet to a dead host has no answer either. So from half the
// timeout on, DNS queries go through the tunnel to several resolvers, and any packet that comes back
// clears the connection. An idle tunnel sends nothing and is not watched.

// DefaultStallTimeout is the stall timeout of a tunnel to WARP when the config sets none.
const DefaultStallTimeout = 6 * time.Second

// stallWatch is the traffic of one connection, as the stall watch sees it.
type stallWatch struct {
	// waitingSince is when the first packet went out after the last one that came in, in
	// nanoseconds since start; 0 when nothing waits for an answer.
	waitingSince atomic.Int64
	start        time.Time
	source       netip.Addr
	resolvers    []netip.Addr
	port         uint16
	id           uint16
}

// newStallWatch is the watch of a connection of the tunnel, nil when it is off.
func (e *Tunnel) newStallWatch() *stallWatch {
	if e.options.StallTimeout <= 0 {
		return nil
	}
	source, resolvers, err := dataCheckRoute(e.options.Address, e.options.DataCheck.Resolvers)
	if err != nil { // the configured resolvers are of another family than the tunnel
		source, resolvers, err = dataCheckRoute(e.options.Address, nil)
	}
	if err != nil {
		return nil
	}
	var random [4]byte
	_, _ = rand.Read(random[:])
	return &stallWatch{
		start:     time.Now(),
		source:    source,
		resolvers: resolvers,
		port:      49152 + binary.BigEndian.Uint16(random[:2])%16384,
		id:        binary.BigEndian.Uint16(random[2:]),
	}
}

// sent notes a packet on its way out; before the write, which a stalled connection may block.
func (w *stallWatch) sent() {
	if w != nil && w.waitingSince.Load() == 0 {
		w.waitingSince.CompareAndSwap(0, max(int64(time.Since(w.start)), 1))
	}
}

// received notes a packet that came in, and reports whether it only answers the watch's queries.
func (w *stallWatch) received(packet []byte) bool {
	if w == nil {
		return false
	}
	w.waitingSince.Store(0)
	return isDNSProbeAnswer(packet, w.resolvers, w.port, w.id)
}

// waiting is how long packets went out with none coming in.
func (w *stallWatch) waiting() time.Duration {
	since := w.waitingSince.Load()
	if since == 0 {
		return 0
	}
	return time.Since(w.start) - time.Duration(since)
}

// run watches conn until ctx, the connection's, ends, and calls stalled when nothing came back for
// timeout.
func (w *stallWatch) run(ctx context.Context, conn dataConn, timeout time.Duration, stalled func()) {
	interval := max(timeout/10, 10*time.Millisecond)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	// the writes have a goroutine of their own: one into a stalled connection may block
	queries := make(chan netip.Addr, 1)
	defer close(queries)
	go func() {
		for resolver := range queries {
			_, _ = conn.WritePacket(buildDNSProbe(w.source, resolver, w.port, w.id))
		}
	}()
	last := time.Now()
	for turn := 0; ; {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		now := time.Now()
		// the wall clock too: the monotonic one stops while some systems sleep
		slept := max(now.Sub(last), now.Round(0).Sub(last.Round(0))) > timeout/2
		last = now
		if slept { // the device slept, or the process was stopped: nobody was there to receive
			w.waitingSince.Store(0)
			continue
		}
		waiting := w.waiting()
		if waiting >= timeout {
			stalled()
			return
		}
		if waiting < timeout/2 {
			continue
		}
		select {
		case queries <- w.resolvers[turn%len(w.resolvers)]:
			turn++
		default:
		}
	}
}

// watchStall starts the stall watch of conn, just adopted; ctx is the connection's.
func (e *Tunnel) watchStall(ctx context.Context, conn *connection) {
	if conn.stall == nil || conn.ipConn == nil {
		return
	}
	go conn.stall.run(ctx, conn.ipConn, e.options.StallTimeout, func() { e.dropStalled(conn) })
}

// dropStalled drops conn, when it is still in use, and has the next connect leave its endpoint.
func (e *Tunnel) dropStalled(conn *connection) {
	err := E.New("MASQUE tunnel to ", conn.endpoint, " stalled: packets went out and none came back in ", e.options.StallTimeout)
	e.mtx.Lock()
	inUse := e.conn == conn
	if inUse {
		e.conn = nil
		e.stalled = conn
		e.connected.Store(false)
		e.lastError.Store(&err)
	}
	e.mtx.Unlock()
	if !inUse {
		return
	}
	e.logger.WarnContext(e.ctx, err, ", looking for another endpoint")
	conn.close()
}

// leaveStalled asks for another endpoint than the one whose connection stalled last, if one did: its
// handshake still works, so the failover after failed connects would never leave it.
func (e *Tunnel) leaveStalled(ctx context.Context) {
	e.mtx.Lock()
	conn := e.stalled
	e.stalled = nil
	e.mtx.Unlock()
	if conn != nil && conn.endpoint != nil {
		e.switchEndpoint(ctx, conn.endpoint, conn.http2)
	}
}

// switchEndpoint asks the endpoint's owner for another endpoint than failed, and uses it for the
// next connects of the HTTP version.
func (e *Tunnel) switchEndpoint(ctx context.Context, failed net.Addr, http2 bool) {
	e.endpointAccess.Lock()
	nextEndpoint := e.options.NextEndpoint
	e.endpointAccess.Unlock()
	if nextEndpoint == nil {
		return
	}
	next := nextEndpoint(failed, http2)
	if next == nil || ctx.Err() != nil { // or it was looked for on the network before
		return
	}
	e.endpointAccess.Lock()
	// the same choice as connectLeg: HTTP/2 uses H2Endpoint when there is one
	if http2 && e.options.H2Endpoint != nil {
		e.options.H2Endpoint = next
	} else {
		e.options.Endpoint = next
	}
	e.endpointAccess.Unlock()
	e.logger.InfoContext(e.ctx, "MASQUE: switched endpoint ", failed, " -> ", next)
}
