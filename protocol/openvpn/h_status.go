package openvpn

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/monitoring"
	E "github.com/sagernet/sing/common/exceptions"
)

// A client gives up for good on an error OpenVPN does not retry: a refused user name and password
// (AUTH_FAILED with auth-retry none), a server certificate it does not trust, a bad configuration.
// Until then it kept saying it was ready, and a URL test through it said only "endpoint is not
// ready yet", so the app could not tell the user why. Failed, with the error, it can: the app asks
// for the credentials again, or offers to trust the certificate whose fingerprint the error carries.
//
// A client that is not on demand is connecting until its tunnel is configured: it said ready while
// still handshaking, so monitoring tested it at once, every dial failed with "endpoint is not ready
// yet", and the app showed "Connection failed" with a working tunnel up to the next test. With
// connecting, monitoring waits for it (see tunnelReady, which also asks for a new test).
//
// An on-demand client stays ready: it is not connected while idle, and is connected by the first
// dial, which a not-ready status would hold back.

// Status is failed once the client gave up; connecting, then ready (reconnecting after a loss)
// for a client that is not on demand; ready for an on-demand one.
func (c *ClientEndpoint) Status() adapter.Status {
	if c.StatusError() != nil {
		return adapter.StatusFailed
	}
	if c.onDemand {
		return adapter.StatusReady
	}
	state := c.state.Load()
	return c.tracker.Status(state != nil && state.started && state.tunnelConfigured && c.client.Ready())
}

// tunnelReady asks monitoring for a new test of the client: tests made while it was connecting
// failed, and the next regular one is minutes away.
func (c *ClientEndpoint) tunnelReady() {
	if c.onDemand {
		return
	}
	if monitor := monitoring.Get(c.ctx); monitor != nil {
		monitor.TestNow(c.Tag())
	}
}

// StatusError is the error the client gave up with, nil while it has not.
func (c *ClientEndpoint) StatusError() error {
	c.statusAccess.Lock()
	terminalError := c.terminalError
	c.statusAccess.Unlock()
	if terminalError == "" {
		return nil
	}
	return E.New(terminalError)
}
