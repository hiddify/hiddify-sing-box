package daemon

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/log"
)

type debugOnlyHandler struct{ messages []string }

func (h *debugOnlyHandler) WriteDebugMessage(message string) {
	h.messages = append(h.messages, message)
}
func (h *debugOnlyHandler) ConnectSSHAgent() (int32, error) { return 0, nil }

type levelHandler struct {
	debugOnlyHandler
	levels []log.Level
}

func (h *levelHandler) WriteMessage(level log.Level, message string) {
	h.levels = append(h.levels, level)
	h.messages = append(h.messages, message)
}

// A handler that takes the level gets every line with it, debug mode or not.
func TestH_WriteMessageKeepsLevel(t *testing.T) {
	handler := &levelHandler{}
	s := NewStartedService(ServiceOptions{Context: context.Background(), Handler: handler, LogMaxLines: 10})
	s.WriteMessage(log.LevelInfo, "connection")
	s.WriteMessage(log.LevelTrace, "trace")
	if len(handler.levels) != 2 || handler.levels[0] != log.LevelInfo || handler.levels[1] != log.LevelTrace {
		t.Fatalf("levels %v, want [info trace]", handler.levels)
	}
	if len(handler.debugOnlyHandler.messages) != 2 {
		t.Fatalf("messages %v", handler.messages)
	}
}

// A handler without it keeps the old behaviour: lines only in debug mode.
func TestH_WriteMessageDebugOnlyHandler(t *testing.T) {
	handler := &debugOnlyHandler{}
	s := NewStartedService(ServiceOptions{Context: context.Background(), Handler: handler, LogMaxLines: 10})
	s.WriteMessage(log.LevelInfo, "quiet")
	if len(handler.messages) != 0 {
		t.Fatalf("got %v outside debug mode", handler.messages)
	}
	s = NewStartedService(ServiceOptions{Context: context.Background(), Handler: handler, Debug: true, LogMaxLines: 10})
	s.WriteMessage(log.LevelInfo, "loud")
	if len(handler.messages) != 1 || handler.messages[0] != "loud" {
		t.Fatalf("got %v in debug mode", handler.messages)
	}
}
