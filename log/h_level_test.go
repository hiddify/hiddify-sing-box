package log

import (
	"context"
	"io"
	"sync"
	"testing"
)

// A hot reload changes the level while connections are logging; run with -race.
func TestH_SetLevelWhileLogging(t *testing.T) {
	factory := NewDefaultFactory(context.Background(), Formatter{}, io.Discard, "", nil, false)
	if err := factory.Start(); err != nil {
		t.Fatal(err)
	}
	defer factory.Close()
	logger := factory.NewLogger("test")
	var wait sync.WaitGroup
	wait.Add(2)
	go func() {
		defer wait.Done()
		for i := 0; i < 1000; i++ {
			logger.Debug("message ", i)
		}
	}()
	go func() {
		defer wait.Done()
		for i := 0; i < 1000; i++ {
			factory.SetLevel(Level(i % 6))
		}
	}()
	wait.Wait()
	factory.SetLevel(LevelWarn)
	if factory.Level() != LevelWarn {
		t.Fatalf("level %d, want %d", factory.Level(), LevelWarn)
	}
}
