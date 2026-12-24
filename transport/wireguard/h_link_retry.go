package wireguard

import (
	"time"

	"github.com/sagernet/wireguard-go/device"
)

// Opening the bind fails while the new network has no usable interface yet, or its port is taken.
// The device then goes down, and nothing brought it up again: no error came back, the endpoint was
// not idle, and a bind update of a device that is down opens nothing. The tunnel stayed dead until
// the next pause. The failure is remembered here, and the next connection or network change tries again.

// hLinkRetryInterval keeps connections made while there is no network from opening the bind each time.
const hLinkRetryInterval = time.Second

// hUp brings the device up and remembers whether that failed. The caller holds stateAccess.
func (e *Endpoint) hUp(wgDevice *device.Device) error {
	err := wgDevice.Up()
	e.hLinkResult(err)
	return err
}

func (e *Endpoint) hLinkResult(err error) {
	if err != nil {
		e.linkFailedAt.Store(time.Now().UnixNano())
	} else {
		e.linkFailedAt.Store(0)
	}
}

// hLinkFailed reports whether the device is down because its bind could not be opened.
func (e *Endpoint) hLinkFailed() bool {
	return e.linkFailedAt.Load() != 0
}

// hLinkRetry reports whether it is time for a connection to try the bind again.
func (e *Endpoint) hLinkRetry() bool {
	failedAt := e.linkFailedAt.Load()
	return failedAt != 0 && time.Since(time.Unix(0, failedAt)) >= hLinkRetryInterval
}

// hBindUpdate opens the bind of the current network. A device whose bind cannot be opened is taken
// down, so that a later try starts it whole. The caller holds stateAccess.
func (e *Endpoint) hBindUpdate(wgDevice *device.Device) error {
	if e.hLinkFailed() {
		return e.hUp(wgDevice)
	}
	err := wgDevice.BindUpdate()
	if err != nil {
		e.hLinkResult(err)
		wgDevice.Down()
	}
	return err
}
