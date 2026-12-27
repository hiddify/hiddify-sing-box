package transport

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// The resolver of a network that forges answers helps while no other server answers, and is never
// asked before them again because it did.
func TestH_GroupLastResortStaysLast(t *testing.T) {
	var up atomic.Bool
	chosen := hMember("chosen", func(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
		if !up.Load() {
			return nil, errors.New("down")
		}
		return hReply("1.1.1.1")(ctx, message)
	})
	system := hMember("system", hReply("203.0.113.7"))
	options := option.GroupDNSServerOptions{Mode: C.DNSGroupModeSequential, LastResort: []string{"system"}}
	group := hNewGroup(t, options, chosen, system)

	for range 3 {
		response, err := hExchange(t, group)
		require.NoError(t, err)
		require.Equal(t, []string{"203.0.113.7"}, hAnswerIPs(response))
	}
	require.Equal(t, 0, group.sequential.score("system"))

	up.Store(true)
	calls := system.calls.Load()
	response, err := hExchange(t, group)
	require.NoError(t, err)
	require.Equal(t, []string{"1.1.1.1"}, hAnswerIPs(response))
	require.Equal(t, calls, system.calls.Load(), "the last resort was asked though the chosen server answers")
}

func TestH_GroupLastResortOptions(t *testing.T) {
	member := hMember("a", hReply("1.1.1.1"))
	for message, options := range map[string]option.GroupDNSServerOptions{
		"needs the group mode sequential": {Servers: []string{"a"}, LastResort: []string{"a"}},
		"is not one of the group's":       {Servers: []string{"a"}, LastResort: []string{"b"}, Mode: C.DNSGroupModeSequential},
	} {
		_, err := NewGroup(hGroupContext(member), log.NewNOPFactory().Logger(), "group", options)
		require.ErrorContains(t, err, message)
	}
}
