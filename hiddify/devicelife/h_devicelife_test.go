package devicelife

import (
	"os"
	"testing"
	"time"
)

// A device starts once, never after Close, and a close waits for a start under way.
func TestH_DeviceStartsOnceAndNeverAfterClose(t *testing.T) {
	var life Life
	if err := life.BeginStart(); err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() {
		life.BeginClose()
		close(closed)
		life.EndClose()
	}()
	select {
	case <-closed:
		t.Fatal("the close did not wait for the start under way")
	case <-time.After(50 * time.Millisecond):
	}
	life.EndStart()
	<-closed
	if err := life.BeginStart(); err != os.ErrClosed {
		t.Fatal("a start after the close: ", err)
	}

	var twice Life
	if err := twice.BeginStart(); err != nil {
		t.Fatal(err)
	}
	twice.EndStart()
	if err := twice.BeginStart(); err != ErrStarted {
		t.Fatal("a second start: ", err)
	}
}
