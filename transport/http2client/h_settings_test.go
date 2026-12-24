package http2client

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestH_WaitSettingsEnds(t *testing.T) {
	old := hSettingsTimeout
	hSettingsTimeout = 50 * time.Millisecond
	defer func() { hSettingsTimeout = old }()
	silent := &clientConn{settings: make(chan struct{}), done: make(chan struct{})}
	if err := silent.hWaitSettings(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want a timeout", err)
	}
	close(silent.settings)
	if err := silent.hWaitSettings(context.Background()); err != nil {
		t.Fatal(err)
	}
}
