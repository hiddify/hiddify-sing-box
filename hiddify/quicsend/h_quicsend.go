// Package quicsend limits what the QUIC connections of a client keep in memory of what they sent.
//
// QUIC keeps every packet until the other side acknowledges it. How many those may be is up to the congestion
// control, which knows the line and not the memory. Hysteria's sends at a fixed speed, whatever the line takes:
// two uploads over a phone's LTE held 25 MB that way within two seconds, half of what iOS gives a VPN, and iOS
// ended it. What these connections receive shares the memory with everything else already, through dynbuf
// (h2window); here what they send does too.
package quicsend

import (
	"time"

	"github.com/hiddify/dynbuf"
)

const (
	// free is what a connection may have on its way without a look at the memory: 19 Mbit/s with a round trip of
	// 160 ms. It never gets less, so that uploads go on beside downloads that fill the memory.
	free = 512 << 10
	// most is the largest window: 470 Mbit/s with a round trip of 100 ms.
	most = 8 << 20

	// settled is after how many round trips a new window shows: the first still brings what the last one sent, and a
	// speed counts when it lasts for two, see sustained.
	settled = 3
	// pause is for how many round trips no larger window is tried after one that brought nothing, unless the line
	// gets faster.
	pause = 8
)

// Window is how much of the memory the packets of one connection may take that are on their way. The connection
// calls it from one goroutine.
//
// The more of them there are, the faster an upload is, until the line is full: from then on more only waits in
// front of it, or is lost there. So the window is doubled while that makes the upload faster, and only then.
type Window struct {
	size    *dynbuf.Size
	used    bool // size was asked
	resting bool // nothing was on its way since
	rest    *time.Timer

	tried  int32   // the window that is tried, 0 for none
	speed  float64 // of the upload at the last change
	last   float64 // of the last round trip
	best   float64 // lately
	rounds int     // since then, or until the next is tried when negative
}

func New() *Window { return &Window{size: dynbuf.Shared.NewSize(most, 1, dynbuf.Worth)} }

// Allows says whether a connection whose packets take so many bytes may send new data.
func (w *Window) Allows(taken int64) bool {
	if taken < free {
		return true
	}
	if !w.used || w.resting {
		w.begin()
	}
	dynbuf.Shared.Check()
	return taken < int64(w.size.Limit())
}

// begin takes the window up to free, where the size starts below.
func (w *Window) begin() {
	if w.resting && w.rest.Stop() {
		w.resting = false // it was too short to give anything back
		return
	}
	w.used, w.resting, w.tried, w.rounds, w.last, w.best = true, false, 0, 0, 0, 0
	for limit := w.size.Limit(); limit < free; {
		w.size.Sent(limit, true, 0)
		if limit == w.size.Limit() {
			break // no memory for it
		}
		limit = w.size.Limit()
	}
}

// Round tells how the last round trip went: how much the packets took at most, whether Allows said no, and what
// arrived of them in which time.
func (w *Window) Round(taken int64, limited bool, carried int64, took time.Duration) {
	if !w.used || w.resting || took <= 0 {
		return
	}
	limit, sent := w.size.Limit(), int32(min(taken, most))
	speed := w.sustained(float64(carried) / took.Seconds())
	w.rounds++
	switch {
	case !limited || w.tried != 0 && w.tried != limit:
		// the app had no more to send, or the memory got short: that says nothing about the window
		w.size.Sent(sent, false, 0)
		w.tried, w.rounds = 0, 0
	case limit < free:
		// the memory was short; up to here a larger one makes no difference yet
		w.size.Sent(sent, true, 0)
		w.tried, w.rounds = 0, 0
	case w.tried != 0 && w.rounds < settled, w.tried == 0 && w.rounds < 0 && speed < w.speed*1.25:
		w.size.Sent(sent, false, 0)
	case w.tried != 0 && speed < w.speed*1.1:
		w.size.Sent(sent, true, 5*dynbuf.Worth) // half of it does as well
		w.tried, w.speed, w.rounds = 0, w.best, -pause
	default:
		w.size.Sent(sent, true, 0) // twice as large, if there is memory for it
		w.tried, w.speed = 0, w.best
		if now := w.size.Limit(); now > limit {
			w.tried = now
		}
		w.rounds = 0
	}
}

// sustained is the speed two round trips in a row had. A stall of the line or of the device makes one slow and the next
// one fast, as what waited arrives at once: with each taken for itself the line seemed to get faster, and the window
// was doubled, up to four times what it had use for. The best speed is forgotten slowly, for the same reason.
func (w *Window) sustained(speed float64) float64 {
	lasting := speed
	if w.last != 0 {
		lasting = min(speed, w.last)
	}
	w.last = speed
	w.best = max(lasting, w.best*63/64)
	return lasting
}

// Rest tells that nothing is on its way any more. The connection gives its share back when that lasts.
func (w *Window) Rest() {
	if !w.used || w.resting {
		return
	}
	w.resting = true
	if w.rest == nil {
		w.rest = time.AfterFunc(dynbuf.RestAfter, w.size.Rest)
	} else {
		w.rest.Reset(dynbuf.RestAfter)
	}
}

// Close gives back what the connection has, for good.
func (w *Window) Close() {
	if w.rest != nil {
		w.rest.Stop()
	}
	w.size.Close()
}
