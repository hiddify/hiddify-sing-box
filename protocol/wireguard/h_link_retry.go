package wireguard

import (
	"time"
)

// Opening the link's sockets fails while the new network has no usable interface yet, or their port is
// taken. Upstream then leaves the link down until the next change of the network. The next connection tries
// again here.

// linkRetryInterval keeps connections made while there is no network from opening the sockets each time.
const linkRetryInterval = time.Second

// linkFailed reports whether the link is down because its sockets could not be opened.
func (w *Endpoint) linkFailed() bool {
	return !w.link.BindFailedAt().IsZero()
}

// linkRetryDue reports whether it is time for a connection to try them again.
func (w *Endpoint) linkRetryDue() bool {
	failedAt := w.link.BindFailedAt()
	return !failedAt.IsZero() && time.Since(failedAt) >= linkRetryInterval
}

// retryLink opens them for a connection, when they are due.
func (w *Endpoint) retryLink() {
	if !w.linkRetryDue() {
		return
	}
	w.stateAccess.Lock()
	defer w.stateAccess.Unlock()
	if w.active && w.linkRetryDue() && !w.suspended.Load() && (w.pause == nil || !w.pause.IsNetworkPaused()) {
		w.startLink()
	}
}
