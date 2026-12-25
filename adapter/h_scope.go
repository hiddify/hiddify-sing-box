package adapter

import "context"

// contextLocked is the scope's context, made at the first call; access must be held. After Close it
// is a canceled one.
func (s *Scope) contextLocked() context.Context {
	if s.ctx == nil {
		s.ctx, s.cancel = context.WithCancel(s.parent)
		if s.closed {
			s.cancel()
		}
	}
	return s.ctx
}

// errLocked is the error of the scope's context, without making one.
func (s *Scope) errLocked() error {
	if s.closed {
		return context.Canceled
	}
	return s.parent.Err()
}
