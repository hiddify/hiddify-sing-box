package warp

import (
	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
)

// StatusError says why the endpoint is not ready, for the app: the error that failed it, or what
// the tunnel inside it says (over MASQUE, why its last connect failed).
func (w *WARPEndpoint) StatusError() error {
	if err := w.failError.Get(); err != nil {
		return err
	}
	if inner, ok := w.currentEndpoint().(adapter.StatusErrorer); ok {
		return inner.StatusError()
	}
	return nil
}

// notReady is the error of a dial while there is no inner endpoint: what the endpoint is doing
// instead, and why its last attempt failed. It said "endpoint not initialized" alone, thousands
// of times, while the reason (a device that could not register) was logged once in between.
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
	return &notReadyError{doing: doing, lastAttempt: w.attemptError.Get()}
}

// notReadyError is a dial while WARP has no tunnel: what it is doing, and why its last attempt
// failed. When another WARP endpoint registers through this one (withWARPAPI), that registration
// keeps only what this one is doing (brief): this one's last attempt went through the other
// endpoints, the asking one too, so each retry took in the others' whole errors and the message
// grew without end, to gigabytes of memory within seconds with a few WARP endpoints
// (hiddify-app#2874).
type notReadyError struct {
	doing       string
	lastAttempt error
}

func (e *notReadyError) Error() string {
	if e.lastAttempt != nil {
		return "WARP is not connected yet, " + e.doing + "; last attempt: " + e.lastAttempt.Error()
	}
	return "WARP is not connected yet, " + e.doing
}

func (e *notReadyError) Unwrap() error {
	return e.lastAttempt
}

// brief is the error without the last attempt.
func (e *notReadyError) brief() error {
	return &notReadyError{doing: e.doing}
}
