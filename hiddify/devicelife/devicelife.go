// Package devicelife is the lifecycle of a tunnel device of the WireGuard, AmneziaWG and MASQUE
// endpoints: it starts once, never after it was closed, and a close waits for a start under way.
//
// A device's Start sent EventUp on its events channel and its Close closed that channel. A Start
// after the Close (an endpoint closed while it started, a hot reload, a lazy endpoint that unloaded)
// sent on the closed channel, a panic that took the whole core down; a second Start blocked on the
// full channel for good. Their order was left to the callers. With a Life the device itself refuses
// what comes out of order.
package devicelife

import (
	"errors"
	"os"
	"sync"
)

// ErrStarted is the error of a second Start.
var ErrStarted = errors.New("device already started")

// Life is the lifecycle of one device. The zero value is a device not started yet.
type Life struct {
	access  sync.Mutex
	started bool
	closed  bool
}

// BeginStart lets the start go on, holding the lifecycle until EndStart: os.ErrClosed after Close,
// ErrStarted after a start, and the start is not to run. A start that fails counts: a device is
// started once.
func (l *Life) BeginStart() error {
	l.access.Lock()
	switch {
	case l.closed:
		l.access.Unlock()
		return os.ErrClosed
	case l.started:
		l.access.Unlock()
		return ErrStarted
	}
	l.started = true
	return nil
}

// EndStart ends a start that BeginStart let go on.
func (l *Life) EndStart() {
	l.access.Unlock()
}

// BeginClose marks the device closed, once a start under way ended, and holds the lifecycle until
// EndClose: no start runs during the close, nor after it.
func (l *Life) BeginClose() {
	l.access.Lock()
	l.closed = true
}

// EndClose ends a close.
func (l *Life) EndClose() {
	l.access.Unlock()
}
