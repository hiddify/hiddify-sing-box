package rule

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

func TestH_AuthUserRegex(t *testing.T) {
	var options option.Rule
	require.NoError(t, json.Unmarshal([]byte(`{"auth_user_regex": ["\\.e3$", "^guest"], "outbound": "x"}`), &options))
	rule, err := NewRule(context.Background(), log.NewNOPFactory().Logger(), options, false)
	require.NoError(t, err)
	for user, match := range map[string]bool{"12.e3": true, "guest": true, "12.e31": false, "12e3": false, "12": false, "": false} {
		require.Equal(t, match, rule.Match(&adapter.InboundContext{User: user}), user)
	}
	require.NoError(t, json.Unmarshal([]byte(`{"auth_user_regex": "(", "outbound": "x"}`), &options))
	_, err = NewRule(context.Background(), log.NewNOPFactory().Logger(), options, false)
	require.ErrorContains(t, err, "auth_user_regex")
}
