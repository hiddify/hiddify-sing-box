package box_test

import (
	"context"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"

	"github.com/stretchr/testify/require"
)

// SiteOutbound walks the route rules for a TLS connection to a site, for who asked for its name,
// without resolving it: a resolve action is skipped, and a rule by address does not match.
func TestH_SiteOutbound(t *testing.T) {
	ctx := include.Context(context.Background())
	options := hParseOptions(t, ctx, `{
		"log": {"disabled": true},
		"outbounds": [
			{"type": "socks", "tag": "a", "server": "127.0.0.1", "server_port": 1},
			{"type": "socks", "tag": "b", "server": "127.0.0.1", "server_port": 1},
			{"type": "selector", "tag": "all", "outbounds": ["a", "b"]}
		],
		"route": {
			"rules": [
				{"action": "sniff"},
				{"port": 53, "action": "hijack-dns"},
				{"action": "resolve"},
				{"ip_cidr": ["0.0.0.0/0"], "outbound": "b"},
				{"domain_suffix": ["blocked.test"], "action": "reject"},
				{"inbound": ["work"], "outbound": "b"},
				{"domain_suffix": ["private.test"], "outbound": "a"}
			],
			"final": "all"
		}
	}`)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	defer instance.Close()
	require.NoError(t, instance.Start())
	router := instance.Router().(adapter.SiteRouter)
	for _, c := range []struct{ site, inbound, outbound string }{
		{"x.private.test", "", "a"},
		{"x.private.test", "work", "b"},
		{"site.test", "", "all"},
		{"x.blocked.test", "", ""},
	} {
		outbound, routed := router.SiteOutbound(c.site, &adapter.InboundContext{Inbound: c.inbound})
		require.Equal(t, c.outbound, outbound, c.site)
		require.Equal(t, c.outbound != "", routed, c.site)
	}
}
