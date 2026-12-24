package call

import (
	"testing"

	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

// What the user sets reaches the call.
func TestH_CallConfigCarriesTheOptions(t *testing.T) {
	inbound := &Inbound{options: option.CallInboundOptions{CallCommonOptions: option.CallCommonOptions{
		MaxBufferedAmount: 5, CredentialsPath: "blink.json", Mode: "dc",
	}}}
	config := inbound.callConfig(nil)
	require.Equal(t, 5, config.MaxBufferedAmount)
	require.Equal(t, "blink.json", config.CredentialsPath)
	require.Equal(t, "dc", config.Mode)
}
