package tls

import (
	"errors"

	E "github.com/sagernet/sing/common/exceptions"
)

// errRealityRejected: the server did not authenticate as the REALITY server of the link and
// answered as its camouflage site. Without it the error was the bare "reality verification
// failed", or, when that site's certificate is not valid for the server name, only
// "x509: certificate is valid for ..., not ...", which reads as a certificate problem of the link
// (#2729).
var errRealityRejected = E.New("the server did not accept this client and answered as its camouflage site: check the public key, short id and server name of the link, and the device clock")

// hRealityAnswered tells whether the handshake failed after the server answered as the camouflage
// site, with a certificate valid for the server name or not.
func hRealityAnswered(err error) bool {
	return errors.Is(err, errRealityVerificationFailed) || errors.Is(err, errRealityRejected)
}
