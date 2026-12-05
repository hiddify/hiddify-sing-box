//go:build with_shadowquic

package include

import (
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/protocol/shadowquic"
)

func registerShadowQUICOutbound(registry *outbound.Registry) {
	shadowquic.RegisterOutbound(registry)
}

func registerShadowQUICInbound(registry *inbound.Registry) {
	shadowquic.RegisterInbound(registry)
}
