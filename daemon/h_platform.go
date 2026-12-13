package daemon

import "github.com/sagernet/sing-box/log"

// LevelMessageWriter is a PlatformHandler that takes every log line with its level, at every
// level, in debug mode or not. A handler without it gets the lines only in debug mode, through
// WriteDebugMessage, which carries no level: the platform could neither filter them by level nor
// show them at all outside debug mode.
type LevelMessageWriter interface {
	WriteMessage(level log.Level, message string)
}

// writeToHandler hands a log line to the platform handler.
func (s *StartedService) writeToHandler(level log.Level, message string) {
	if writer, ok := s.handler.(LevelMessageWriter); ok {
		writer.WriteMessage(level, message)
		return
	}
	if s.debug {
		s.handler.WriteDebugMessage(message)
	}
}
