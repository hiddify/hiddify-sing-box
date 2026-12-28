// Package recvqueue holds what the connections inside one tunnel received and did not read yet.
//
// The tunnels that use it (Sudoku's multiplex, the call tunnel) have one reader for all their
// connections and no flow control for each. An app that stops reading (a paused download) makes
// its connection pile up data, and there are three ways out: keep all of it, which ends the iOS
// VPN extension at 50 MB; stop the tunnel's reader, which stops every other connection too; or
// end that connection. The queue keeps a bounded amount, then holds the reader back, so a reader
// that is only slow gets all its data, and ends the connection once its reader took nothing for
// StallTimeout.
package recvqueue

import (
	"io"
	"os"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/pipe"
)

const (
	// MaxQueue is how much one connection holds, and MaxTotal all of a tunnel's.
	MaxQueue = 4 << 20
	MaxTotal = 8 << 20
	// StallTimeout is how long a reader may take nothing while the tunnel waits for it.
	StallTimeout = 5 * time.Second
	// chunkCost is what a chunk costs besides its bytes, or a flood of tiny ones goes past the limits.
	chunkCost = 64
)

// ErrOverflow ends a connection whose reader is too far behind.
var ErrOverflow = E.New("the connection was not read for too long")

// Group is the queues of one tunnel.
type Group struct {
	access  sync.Mutex
	total   int
	unread  map[*Queue]struct{} // the queues that hold something
	waiting int                 // calls of Push that wait for room
	room    chan struct{}       // closed when there may be room
}

func NewGroup() *Group {
	return &Group{unread: make(map[*Queue]struct{}), room: make(chan struct{})}
}

// Queue is the received data of one connection.
type Queue struct {
	group      *Group
	onOverflow func()
	deadline   pipe.Deadline
	ready      chan struct{} // has an item when there may be something to read
	done       chan struct{} // closed when ended

	// guarded by group.access
	chunks   [][]byte
	size     int       // the cost of chunks
	lastRead time.Time // of the reader, or when the tunnel began to wait for it, whichever is later
	awaited  bool      // the tunnel waits for the reader, since lastRead at the latest
	ended    bool
	dropped  bool
	err      error
}

// NewQueue returns a queue of the group. onOverflow is called, in a goroutine of its own, when
// the queue was dropped because its reader is too far behind: it tells the peer.
func (g *Group) NewQueue(onOverflow func()) *Queue {
	return &Queue{
		group:      g,
		onOverflow: onOverflow,
		deadline:   pipe.MakeDeadline(),
		ready:      make(chan struct{}, 1),
		done:       make(chan struct{}),
	}
}

// Push adds data, which the queue owns from then on, and drops it when the queue has ended. When
// the queue or the group is full it waits for a reader, unless wait is false: then, or once the
// reader stalled, the connection that is behind is ended.
func (q *Queue) Push(data []byte, wait bool) {
	g := q.group
	cost := len(data) + chunkCost
	g.access.Lock()
	defer g.access.Unlock()
	for !q.ended {
		queueFull := q.size > 0 && q.size+cost > MaxQueue
		if !queueFull && (g.total == 0 || g.total+cost <= MaxTotal) {
			if q.size == 0 {
				q.lastRead = time.Now()
				g.unread[q] = struct{}{}
			}
			q.chunks = append(q.chunks, data)
			q.size += cost
			g.total += cost
			q.signalReady()
			return
		}
		if wait {
			q.awaitLocked(queueFull)
		}
		behind, left := q, time.Until(q.lastRead.Add(StallTimeout))
		if !queueFull {
			behind, left = g.mostBehind(wait)
		}
		if !wait || left <= 0 {
			behind.endLocked(ErrOverflow, true)
			go behind.onOverflow()
			continue
		}
		g.waitRoom(left)
	}
}

// awaitLocked starts the time a reader has once the tunnel waits for it: that it paused before cost nobody
// anything. With a full group the tunnel waits for all of its readers.
func (q *Queue) awaitLocked(queueFull bool) {
	begin := func(q *Queue) {
		if !q.awaited {
			q.awaited, q.lastRead = true, time.Now()
		}
	}
	if queueFull {
		begin(q)
		return
	}
	for queue := range q.group.unread {
		begin(queue)
	}
}

// mostBehind returns the queue to end when the group is full: the largest, or the largest whose
// reader stalled when there is still time to wait. A queue below the average is not looked at,
// ending it would not make much room.
func (g *Group) mostBehind(wait bool) (behind *Queue, left time.Duration) {
	for q := range g.unread {
		if q.size < g.total/len(g.unread) {
			continue
		}
		qLeft := time.Duration(0)
		if wait {
			qLeft = max(time.Until(q.lastRead.Add(StallTimeout)), 0)
		}
		if behind == nil || qLeft < left || qLeft == left && q.size > behind.size {
			behind, left = q, qLeft
		}
	}
	return
}

// waitRoom waits, without the lock, until there may be room.
func (g *Group) waitRoom(timeout time.Duration) {
	g.waiting++
	room := g.room
	g.access.Unlock()
	timer := time.NewTimer(timeout)
	select {
	case <-room:
	case <-timer.C:
	}
	timer.Stop()
	g.access.Lock()
	g.waiting--
}

func (g *Group) signalRoom() {
	if g.waiting > 0 {
		close(g.room)
		g.room = make(chan struct{})
	}
}

func (q *Queue) signalReady() {
	select {
	case q.ready <- struct{}{}:
	default:
	}
}

// Read returns what was pushed, then the error the queue ended with.
func (q *Queue) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		select {
		case <-q.deadline.Wait():
			return 0, os.ErrDeadlineExceeded
		default:
		}
		n, err, ok := q.tryRead(p)
		if ok {
			return n, err
		}
		select {
		case <-q.ready:
		case <-q.done:
		case <-q.deadline.Wait():
		}
	}
}

func (q *Queue) tryRead(p []byte) (n int, err error, ok bool) {
	g := q.group
	g.access.Lock()
	defer g.access.Unlock()
	if len(q.chunks) == 0 {
		return 0, q.err, q.ended
	}
	n = copy(p, q.chunks[0])
	cost := n
	if n == len(q.chunks[0]) {
		cost += chunkCost
		q.chunks[0] = nil
		q.chunks = q.chunks[1:]
	} else {
		q.chunks[0] = q.chunks[0][n:]
	}
	q.size -= cost
	g.total -= cost
	q.lastRead, q.awaited = time.Now(), false
	if len(q.chunks) == 0 {
		q.chunks = nil
		delete(g.unread, q)
	} else {
		q.signalReady() // for another reader
	}
	g.signalRoom()
	return n, nil, true
}

// End ends the queue: what it holds can still be read, then err is returned.
func (q *Queue) End(err error) {
	q.group.access.Lock()
	defer q.group.access.Unlock()
	q.endLocked(err, false)
}

// Drop ends the queue and frees what it holds. Reading returns err.
func (q *Queue) Drop(err error) {
	q.group.access.Lock()
	defer q.group.access.Unlock()
	q.endLocked(err, true)
}

func (q *Queue) endLocked(err error, drop bool) {
	if err == nil {
		err = io.EOF
	}
	g := q.group
	if !q.ended {
		q.ended, q.err = true, err
		close(q.done)
	}
	if drop && !q.dropped {
		q.dropped, q.err = true, err
		g.total -= q.size
		q.chunks, q.size = nil, 0
		delete(g.unread, q)
	}
	g.signalRoom()
}

func (q *Queue) SetReadDeadline(t time.Time) error {
	q.deadline.Set(t)
	return nil
}
