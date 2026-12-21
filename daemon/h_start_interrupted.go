package daemon

import (
	"context"
	"fmt"
)

// ErrStartInterrupted is what StartOrReloadService returns when InterruptStart, a stop or another
// start gave its start up: no service runs. It is a context.Canceled. The start used to return nil,
// which a caller could not tell from a start that worked, and left the status at STARTING with no
// start under way.
var ErrStartInterrupted = fmt.Errorf("start interrupted: %w", context.Canceled)

// hStartInterrupted sets the status of a start given up: idle, as no service runs; what asked for
// the interrupt (a stop, another start) goes on from there. serviceAccess is held.
func (s *StartedService) hStartInterrupted() {
	s.updateStatus(ServiceStatus_IDLE)
}
