package warp

import (
	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
)

// StatusError says why the endpoint is not ready, for the app: the error that failed it, what
// the tunnel inside it says (over MASQUE, why its last connect failed), or, with no tunnel yet,
// why its last attempt failed.
func (w *WARPEndpoint) StatusError() error {
	if err := w.failError.Get(); err != nil {
		return err
	}
	if inner, ok := w.currentEndpoint().(adapter.StatusErrorer); ok {
		return inner.StatusError()
	}
	return w.attemptError.Get()
}

// notReady is the error of a dial while there is no inner endpoint: what the endpoint is doing
// instead. It said "endpoint not initialized" alone, thousands of times. Why its last attempt
// failed is logged at every attempt and is the endpoint's StatusError; it is not in the dial's
// error, which other components keep (see notReadyError).
func (w *WARPEndpoint) notReady() error {
	select {
	case <-w.done:
		return E.New("WARP is closed")
	default:
	}
	if err := w.failError.Get(); err != nil {
		return E.Cause(err, "WARP failed")
	}
	var doing string
	waitingDetour := w.waitingDetour.Load()
	switch {
	case waitingDetour != nil:
		doing = "waiting for its detour " + *waitingDetour
	case w.registering.Load():
		doing = "registering a device"
	case w.selecting.Load():
		doing = "auto mode is choosing a tunnel"
	case w.scanStatus.IsScanning():
		doing = "searching for an endpoint that answers"
	default:
		doing = "connecting"
	}
	return &notReadyError{doing: doing}
}

// notReadyError is a dial while WARP has no tunnel: what it is doing. It holds nothing more, so its
// size is bounded however it is passed on. It used to hold why the endpoint's last attempt failed;
// when another WARP endpoint registered through this one, that attempt had gone through the other
// endpoints, the asking one too, so each retry took in the others' whole errors and the message
// grew without end, to gigabytes of memory within seconds with a few WARP endpoints
// (hiddify-app#2874). Dropping it where it was recognized (errors.As) did not cover an error that
// another component had formatted into its own text, a group's or a detour's.
type notReadyError struct {
	doing string
}

func (e *notReadyError) Error() string {
	return "WARP is not connected yet, " + e.doing
}
