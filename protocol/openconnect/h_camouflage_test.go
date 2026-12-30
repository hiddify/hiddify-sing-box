package openconnect

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/schema"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// The endpoint hands the secret and the MTU to the library, and a protected profile hides the secret.
func TestH_CamouflageOptions(t *testing.T) {
	options := option.OpenConnectEndpointOptions{Server: "vpn.example.com", CamouflageSecret: "MySecret", BaseMTU: 1300}
	e := &Endpoint{loopContext: context.Background()}
	clientOptions, err := e.buildClientOptions(options, N.SystemDialer)
	require.NoError(t, err)
	require.Equal(t, "MySecret", clientOptions.CamouflageSecret)
	require.Equal(t, uint32(1300), clientOptions.BaseMTU)
	require.True(t, schema.IsSensitiveField("camouflage_secret"))
}
