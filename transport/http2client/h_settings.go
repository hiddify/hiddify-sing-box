package http2client

import (
	"context"

	C "github.com/sagernet/sing-box/constant"
)

// hSettingsTimeout bounds the wait for the server's SETTINGS, a variable for the tests.
var hSettingsTimeout = C.TCPTimeout

// hWaitSettings is waitSettings with a limit: a server that finished TLS and never sent its SETTINGS
// held every stream but the first for ever.
func (cc *clientConn) hWaitSettings(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, hSettingsTimeout)
	defer cancel()
	return cc.waitSettings(ctx)
}
