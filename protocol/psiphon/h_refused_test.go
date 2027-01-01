package psiphon

import (
	"errors"
	"testing"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/crypto/ssh"
	psiphonErrors "github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/errors"

	"github.com/stretchr/testify/require"
)

// hiddify-app#3215: the Psiphon server's refusal, wrapped as the tunnel core wraps it, says that the
// tunnel is up and keeps the server's own words; other errors stay as they are.
func TestH_PsiphonRefusedExplained(t *testing.T) {
	t.Parallel()
	refusal := &ssh.OpenChannelError{Reason: ssh.Prohibited, Message: "administratively prohibited"}
	err := explainRefused(psiphonErrors.Trace(psiphonErrors.Trace(refusal)))
	require.ErrorContains(t, err, refusedMessage)
	require.ErrorContains(t, err, "administratively prohibited")
	require.ErrorIs(t, err, refusal)

	for _, other := range []error{
		errors.New(noActiveTunnels),
		&ssh.OpenChannelError{Reason: ssh.ConnectionFailed, Message: "connect failed"},
	} {
		require.Equal(t, other, explainRefused(other))
	}
	require.NoError(t, explainRefused(nil))
}
