package adapter

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
)

// lateDevice is a component like WireGuard's stack device: its Close closes a channel its
// Start sends on.
type lateDevice struct {
	entered chan struct{}
	release chan struct{}
	events  chan int
	closed  atomic.Bool
	added   atomic.Bool
}

func (d *lateDevice) Start(stage StartStage, scope *Scope) error {
	switch stage {
	case StartStateInitialize:
		scope.Add(func() error {
			d.closed.Store(true)
			close(d.events)
			return nil
		})
	case StartStateStart:
		close(d.entered)
		<-d.release
		d.events <- 1 // panics when Close ran under this stage
		scope.Add(func() error {
			d.added.Store(true)
			return nil
		})
	}
	return nil
}

// TestH_ScopeCloseWaitsForLateStart: a scope closed while a component started late is in a
// start stage (WARP's inner endpoint during a hot reload, hiddify-app#3004) closes it once the
// stage returns, and runs the cleanups that stage registered.
func TestH_ScopeCloseWaitsForLateStart(t *testing.T) {
	scope := NewScope(context.Background(), log.NewNOPFactory().Logger())
	device := &lateDevice{entered: make(chan struct{}), release: make(chan struct{}), events: make(chan int, 1)}
	started := make(chan error, 1)
	go func() {
		started <- StartLate(scope, "endpoint/test", device)
	}()
	<-device.entered
	closed := make(chan struct{})
	go func() {
		scope.Close()
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("scope closed under a running start stage")
	case <-time.After(100 * time.Millisecond):
	}
	if device.closed.Load() {
		t.Fatal("component closed under its running start stage")
	}
	close(device.release)
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("scope did not close after the start stage returned")
	}
	if err := <-started; err == nil {
		t.Fatal("the next start stage ran in a closed scope")
	}
	if !device.closed.Load() || !device.added.Load() {
		t.Fatal("cleanups of the component did not run")
	}
}

// TestH_ScopeCloseChildWaitsForLateStart: closing one component of a scope (hot reload's
// CloseLate) waits for its running start stage too.
func TestH_ScopeCloseChildWaitsForLateStart(t *testing.T) {
	scope := NewScope(context.Background(), log.NewNOPFactory().Logger())
	device := &lateDevice{entered: make(chan struct{}), release: make(chan struct{}), events: make(chan int, 1)}
	go StartLate(scope, "endpoint/test", device)
	<-device.entered
	closed := make(chan struct{})
	go func() {
		CloseLate(scope, device)
		close(closed)
	}()
	time.Sleep(100 * time.Millisecond)
	if device.closed.Load() {
		t.Fatal("component closed under its running start stage")
	}
	close(device.release)
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("component did not close after the start stage returned")
	}
	if !device.closed.Load() {
		t.Fatal("component was not closed")
	}
}
