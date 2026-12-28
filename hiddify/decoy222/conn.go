//go:build linux || windows

// Ported from patterniha/Xray-core's "Decoy222" dialMode
// (https://github.com/patterniha/Xray-core, transport/internet/decoy at abed16e3d026, Mozilla Public
// License 2.0). Changes: the hop
// probes go through the caller's dialer, the logs through sing-box's logger, no counters.

package decoy222

import (
	"bytes"
	"context"
	"net"
	"slices"
	"syscall"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

var decoyVerdictWait = 3 * time.Second

var ttls = newTTLCache()

const (
	decoyQueueWait  = time.Second
	decoyPoll       = time.Millisecond
	decoyAckWait    = 5 * time.Second
	decoySettle     = 30 * time.Millisecond
	decoySettleMost = 500 * time.Millisecond
	hopWait         = 500 * time.Millisecond
	hopWaitMost     = 2500 * time.Millisecond
)

var (
	hopCoarse = []int{4, 8, 12, 16, 20, 24}
	// for servers farther than those. Linux and Android send their packets with TTL 64
	hopFar = []int{28, 32, 36, 40, 48, 64}
)

var ipOptionNops = []byte{1, 1, 1, 1}

func (c *decoyConn) RawConn() net.Conn { return c.Conn }

func (c *decoyConn) SyscallConn() (syscall.RawConn, error) { return c.raw, nil }

func (c *decoyConn) Write(p []byte) (int, error) {
	phase, before := c.phase.Load(), len(c.held)
	if phase == 2 || len(p) == 0 || phase == 1 && before == 0 && isChangeCipherSpec(p) {
		return c.Conn.Write(p)
	}
	c.held = append(c.held, p...)
	b, at := c.held, 0
	if phase == 1 && len(b) >= 6 && isChangeCipherSpec(b[:6]) {
		at = 6
	}
	// freedom writes what it reads from the app's connection, often one packet of a ClientHello at a time
	if partialHello(b[at:]) {
		return len(p), nil
	}
	c.held = nil
	c.phase.Store(phase + 1)
	var n int
	var err error
	// the second ClientHello comes after a HelloRetryRequest
	if phase == 0 || secondHelloAt(b) >= 0 {
		n, err = c.spoof(b, at, phase == 0)
	} else {
		n, err = c.Conn.Write(b)
	}
	return max(0, n-before), err
}

func (c *decoyConn) unchanged(p []byte, why string) (int, error) {
	if c.opt.strict {
		c.Conn.Close()
		// the caller often logs only the read side's "use of closed network connection"
		logWarning(c.ctx, "Decoy222 strict: closed the connection to ", c.addr, ", ", why)
		return 0, E.New("Decoy222 strict: closed the connection to ", c.addr, ", ", why)
	}
	logWarning(c.ctx, "Decoy222: sent unchanged to ", c.addr, ", ", why)
	return c.Conn.Write(p)
}

// A TLS 1.3 ServerHello echoes the session ID of the ClientHello it answers. A TLS 1.2
// server picks its own, so only the decoy's ID proves anything.
func (c *decoyConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		if sid := c.sid.Swap(nil); sid != nil && bytes.Equal(helloSessionID(p[:n]), *sid) {
			c.reportReached()
		}
	}
	return n, err
}

func (c *decoyConn) pickDrop() (decoyDrop, bool) {
	if c.opt.drop.kind != dropAuto {
		return c.opt.drop, c.usable(c.opt.drop)
	}
	ttl := c.autoTTL()
	for range 2 {
		if ttl > 0 && ttls.works(c.key, dropTTL) {
			return decoyDrop{kind: dropTTL, ttl: ttl}, true
		}
		for kind := dropTTL + 1; kind < dropKinds; kind++ {
			if d := (decoyDrop{kind: kind}); c.usable(d) && ttls.works(c.key, kind) {
				return d, true
			}
		}
		ttls.forgive(c.key)
	}
	return decoyDrop{}, false
}

// silentWait is how long the server may stay silent before the decoy counts as lost: a
// firewall that did not see it first lets nothing through. rttUs is 0 when it was not measured,
// as after a lost SYN: Windows may send the rest, or repeat it, only after 3 s then.
func silentWait(rttUs uint32) time.Duration {
	if rttUs == 0 {
		return 4500 * time.Millisecond
	}
	return max(time.Second, 4*time.Duration(rttUs)*time.Microsecond)
}

// giveUp closes the connection after silentWait: a new one is faster than waiting for it.
func (c *decoyConn) giveUp() {
	c.reported.Store(true)
	logWarning(c.ctx, "Decoy222: closed the connection to ", c.addr, ", no answer after the decoy sent with ", c.drop)
	c.failed()
	c.Close()
}

func (c *decoyConn) failed() {
	if ttls.failed(c.key, c.drop) {
		logWarning(c.ctx, "Decoy222: no answer from ", c.addr, " after several decoys sent with ", c.drop, ", auto tries another drop")
	}
}

// closeSilent is giveUp for embed, which has no decoyConn. Called before the first bytes go out,
// it closes conn after silentWait when nothing came back.
func closeSilent(ctx context.Context, conn net.Conn, raw syscall.RawConn) {
	wait, silent := watchSilent(raw)
	if silent == nil {
		return
	}
	time.AfterFunc(wait, func() {
		if silent() {
			logWarning(ctx, "Decoy222 embed: closed the connection to ", conn.RemoteAddr(), ", no answer after the decoy")
			conn.Close()
		}
	})
}

// autoTTL measures how far the server is and stays ttlMargin below.
func (c *decoyConn) autoTTL() int {
	return ttls.decoyTTL(c.key, func(near int) int {
		hop := measureHop(c.ctx, c.raw, c.probe, near)
		logDebug(c.ctx, "Decoy222: hop ", hop, " for ", c.addr)
		return hop
	})
}

// measureHop returns the lowest TTL whose SYN completes, 0 when none does, -1 when the real
// socket is closed already. The probes are dialed like the real socket, to take its route.
func measureHop(ctx context.Context, raw syscall.RawConn, probe ProbeFunc, near int) int {
	rttUs, err := socketRTT(raw)
	if err != nil {
		return -1
	}
	rtt := time.Duration(rttUs) * time.Microsecond
	if rtt == 0 {
		// the check of near would wait hopWaitMost for a server that is farther
		near = 0
	}
	dial := func(ctx context.Context, ttl int) bool {
		conn, err := probe(ctx, ttl)
		if err != nil {
			return false
		}
		// linger 0: a reset, so no probe stays half open at the server or in TIME_WAIT
		if tcpConn, isTCP := socketOf(conn); isTCP {
			_ = tcpConn.SetLinger(0)
		}
		conn.Close()
		return true
	}
	return searchHop(near, func(ttls []int) int { return hopRound(context.WithoutCancel(ctx), rtt, ttls, dial) })
}

// searchHop finds the lowest TTL that completes: a coarse round, another one for a far server,
// then the TTLs up to its answer. round gives the lowest TTL of its list that connected, 0 when
// none did. Most servers are as far as the last one, near, and one round of three probes
// confirms that. One probe lost never gives a decoy that reaches the server.
func searchHop(near int, round func(ttls []int) int) int {
	hop, low := 0, near-ttlMargin
	if low > 0 {
		if hop = round([]int{low, low, near + 1}); hop == near+1 {
			return near
		}
	}
	// this one is nearer if low connected, else farther
	nearer := hop > 0
	for _, coarse := range [][]int{hopCoarse, hopFar} {
		coarse = slices.DeleteFunc(slices.Clone(coarse), func(ttl int) bool { return (ttl < low) != nearer })
		if found := round(coarse); found > 0 {
			hop = found
			break
		}
	}
	for hop > 0 {
		below := 0
		for _, ttl := range slices.Concat(hopCoarse, hopFar) {
			if ttl < hop {
				below = ttl
			}
		}
		// both ends go out again: below connects if its probe was lost before
		var fine []int
		for ttl := max(below, ttlNearest-1); ttl <= hop; ttl++ {
			fine = append(fine, ttl)
		}
		switch found := round(fine); {
		case found == 0:
			// not even hop came back, so this round is lost: the decoy takes below
			return below + ttlMargin
		case found > below:
			return found
		}
		hop = below
	}
	return 0
}

// hopTime is how long a round lasts: a probe completes one round trip after it left.
func hopTime(rtt time.Duration) time.Duration {
	return min(max(hopWait, 2*rtt+100*time.Millisecond), hopWaitMost)
}

// hopRound dials once with each TTL, all at the same time, and returns the lowest that connected.
// A probe that dies on the way gets no answer, so a round takes all of hopTime: a late answer looks
// the same until it comes, and a low TTL missed gives a decoy that reaches the server. rtt is 0 when
// it was not measured: the first answer tells it then, and may take hopWaitMost.
func hopRound(ctx context.Context, rtt time.Duration, ttls []int, dial func(ctx context.Context, ttl int) bool) int {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	start, wait := time.Now(), hopWaitMost
	if rtt > 0 {
		wait = hopTime(rtt)
	}
	end := time.AfterFunc(wait, cancel)
	defer end.Stop()
	got := make(chan int, len(ttls))
	for _, ttl := range ttls {
		go func() {
			if !dial(ctx, ttl) {
				ttl = 0
			}
			got <- ttl
		}()
	}
	hop := 0
	for range ttls {
		ttl := <-got
		if ttl == 0 {
			continue
		}
		if rtt == 0 {
			rtt = time.Since(start)
			end.Reset(hopTime(rtt) - rtt)
		}
		if hop == 0 || ttl < hop {
			hop = ttl
		}
	}
	return hop
}
