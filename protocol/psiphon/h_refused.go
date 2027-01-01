package psiphon

import (
	"errors"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/crypto/ssh"
	E "github.com/sagernet/sing/common/exceptions"
)

// refusedMessage begins the error of a connection the Psiphon server did not open. The app
// recognizes it by this text, to say in plain words what to do: changed here, it changes there too
// (docs/hiddify/app_considerations.md).
const refusedMessage = "psiphon is connected, but its server could not or would not connect to this destination"

// explainRefused says what a refusal of the Psiphon server means. The server answers every
// connection it does not open with "administratively prohibited", and tells no more: its rules may
// not allow the address or port, or the destination may not have answered it in its 10 seconds.
// Alone, the words read as a fault of the tunnel, which is up: the answer came through it.
func explainRefused(err error) error {
	var refused *ssh.OpenChannelError
	if errors.As(err, &refused) && refused.Reason == ssh.Prohibited {
		return E.Cause(err, refusedMessage)
	}
	return err
}
