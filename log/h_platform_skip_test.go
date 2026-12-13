package log

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

type recordingWriter struct{ messages []string }

func (w *recordingWriter) WriteMessage(level Level, message string) {
	w.messages = append(w.messages, message)
}

// A line logged with ContextWithoutPlatformWriters reaches the file but not the platform.
func TestH_ContextWithoutPlatformWriters(t *testing.T) {
	var file bytes.Buffer
	platform := &recordingWriter{}
	factory := NewDefaultFactory(context.Background(), Formatter{DisableColors: true}, &file, "", platform, false)
	if err := factory.Start(); err != nil {
		t.Fatal(err)
	}
	defer factory.Close()
	logger := factory.Logger()
	logger.InfoContext(ContextWithoutPlatformWriters(context.Background()), "own line")
	logger.Info("engine line")
	if len(platform.messages) != 1 || !strings.Contains(platform.messages[0], "engine line") {
		t.Fatalf("platform got %q, want only the engine line", platform.messages)
	}
	if !strings.Contains(file.String(), "own line") || !strings.Contains(file.String(), "engine line") {
		t.Fatalf("file got %q, want both lines", file.String())
	}
}
