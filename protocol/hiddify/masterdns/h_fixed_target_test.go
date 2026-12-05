package masterdns

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

// In tcp mode every connection goes to the server's fixed target; in socks5 mode, the default, to
// its destination.
func TestH_MasterDNSFixedTarget(t *testing.T) {
	t.Parallel()
	for mode, fixed := range map[string]bool{"": false, "socks5": false, "tcp": true, " TCP ": true} {
		out := &Outbound{options: option.MasterDNSOptions{Mode: mode}}
		require.Equal(t, fixed, out.FixedTarget(), mode)
		require.Equal(t, fixed, adapter.HasFixedTarget(out), mode)
	}
}
