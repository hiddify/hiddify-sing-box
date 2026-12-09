package openvpn

import (
	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
)

// A client gives up for good on an error OpenVPN does not retry: a refused user name and password
// (AUTH_FAILED with auth-retry none), a server certificate it does not trust, a bad configuration.
// Until then it kept saying it was ready, and a URL test through it said only "endpoint is not
// ready yet", so the app could not tell the user why. Failed, with the error, it can: the app asks
// for the credentials again, or offers to trust the certificate whose fingerprint the error carries.
//
// It stays ready otherwise, as before: an on-demand client is not connected while idle, and is
// connected by the first dial, which a not-ready status would hold back.

// Status is failed once the client gave up, ready otherwise.
func (c *ClientEndpoint) Status() adapter.Status {
	if c.StatusError() != nil {
		return adapter.StatusFailed
	}
	return adapter.StatusReady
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
