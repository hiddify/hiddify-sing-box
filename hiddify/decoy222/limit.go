//go:build linux || windows

// Ported from patterniha/Xray-core's "Decoy222" dialMode
// (https://github.com/patterniha/Xray-core, transport/internet/decoy at 0ede5d30e090, Mozilla Public
// License 2.0). Changes: the logs go through sing-box's logger, no counters.

package decoy222

import (
	"syscall"
	"time"
)

const (
	// a firewall that limits a connection stops it within its first 50 packets, or it drops every
	// second one for a while and stops it later. So nobody has to watch it after this many bytes,
	// unless more than a third of the packets get lost. One packet confirms up to 64 KB
	limitSent, limitReceived = 128 << 10, 8 << 20
	// the seconds that the server gives no answer, times those of them with a resend. These come
	// after about 0.3, 1, 2.2 and 4.6 s, on a slow line later: it takes 6 to 10 s
	limitWait = 15
)

// traffic is what the system counts for a connection.
type traffic struct {
	confirmed uint64 // the bytes that the server confirmed
	received  uint64 // the bytes from the server
	arrived   uint64 // grows with all data of the server, also with what it sends again
	answers   uint64 // grows when it answers but confirms nothing new, as while it has no room
	resent    uint64 // the bytes that this side sent again
	waiting   bool   // the server has room, but does not confirm what was sent
	open      bool
	ended     bool // closed, but not by this side
}

// watchLimit closes a connection that the firewall limits, because it did not see the decoy or does
// not allow its name for this IP: the handshake works, but some packets later nothing from this side
// gets through. Then the server confirms nothing, or it sends the same data again and again since it
// gets no confirmation. With a tcpUserTimeout the system decides.
func (c *decoyConn) watchLimit(who string) {
	if timeout, _ := c.option(syscall.IPPROTO_TCP, userTimeout); timeout != 0 {
		return
	}
	waited, resent, repeats := 0, 0, 0
	for last := c.traffic(); last.open && last.received < limitReceived && (last.confirmed < limitSent || 2*last.resent > last.confirmed); {
		// all connections at the same time: the computer wakes up only once
		part := time.Duration(time.Now().Nanosecond())
		time.Sleep(3*time.Second/2 - (part+time.Second/2)%time.Second)
		now := c.traffic()
		if !now.open {
			return
		}
		waited++
		news, limited := now.confirmed > last.confirmed || now.received-last.received >= newData, false
		switch {
		case news || now.answers > last.answers || !now.waiting:
			waited, resent = 0, 0
		case now.resent > last.resent:
			resent++
		case waited*resent > limitWait:
			limited = true
		}
		if news {
			repeats = 0
		} else if now.arrived > last.arrived && !now.waiting {
			if repeats++; repeats == 2 {
				limited = !c.heard()
			}
		}
		if limited {
			logWarning(c.ctx, who, ": closed the connection to ", c.RemoteAddr(), ", nothing arrives there any more. If this happens often, the firewall does not see the decoy or does not allow its name for this IP")
			c.Close()
			return
		}
		last = now
	}
}

// heard asks the server with keepalive packets, one a second, whether it still hears this side. No
// system tells of an answer, but it closes a connection that gives none to keepLost of them.
func (c *decoyConn) heard() bool {
	for _, o := range [...]struct{ level, name, value int }{
		{syscall.IPPROTO_TCP, keepCount, keepLost},
		{syscall.IPPROTO_TCP, keepInterval, 1},
		{syscall.IPPROTO_TCP, keepIdle, 1},
		{syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 1},
	} {
		old, err := c.option(o.level, o.name)
		if err != nil || c.setOption(o.level, o.name, o.value) != nil {
			return true
		}
		defer c.setOption(o.level, o.name, old)
	}
	for second := range 8 {
		time.Sleep(time.Second)
		// on Linux what waits for a confirmation stops the keepalive packets, watchLimit sees that
		if now := c.traffic(); !now.open || now.waiting {
			return !now.ended || second < keepLost-1
		}
	}
	return true
}

func (c *decoyConn) option(level, name int) (value int, err error) {
	if cerr := c.raw.Control(func(fd uintptr) { value, err = syscall.GetsockoptInt(socket(fd), level, name) }); cerr != nil {
		err = cerr
	}
	return value, err
}

func (c *decoyConn) setOption(level, name, value int) (err error) {
	if cerr := c.raw.Control(func(fd uintptr) { err = syscall.SetsockoptInt(socket(fd), level, name, value) }); cerr != nil {
		err = cerr
	}
	return err
}
