//go:build with_call

package box_test

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// hCallConfig has the options on both sides of a call. The box is made and never started: a start
// would join a call.
func hCallConfig(options string) string {
	return `{"inbounds": [{"type": "call", "tag": "in", ` + options + `}],
		"outbounds": [{"type": "direct", "tag": "direct"}, {"type": "call", "tag": "out", ` + options + `}]}`
}

// Configs of before Blink and credentials_path load as they did, with whatever mode they have:
// only wbstream ever refused one.
func TestH_CallConfigsKeepLoading(t *testing.T) {
	for _, options := range []string{
		`"platform":"vk","join_link":"https://vk.ru/call/join/a","mode":"dc","memory_limit":5,"max_buffered_amount":-1`,
		`"platform":"telemost","join_link":"a","mode":"any","cookies":[{"name":"a","value":"b"}]`,
		`"platform":"dion","join_link":"dion://a","read_buffer":100`,
		`"platform":"dion","join_link":"dion://a","detour":"direct"`,
		`"platform":"wbstream","join_link":"a","mode":"video"`,
		`"platform":"bitrix","join_link":"a","mode":"x"`,
		`"platform":"blink","join_link":"blink://1","mode":"video+kcp","credentials_path":"blink.json"`,
	} {
		instance, _, _, err := hNewBox(t, hCallConfig(options))
		require.NoError(t, err, options)
		instance.Close()
	}
}

// A config can come from a subscription: a credentials_path that is a path is refused when the
// config is loaded, on every platform and on both sides. So is a mode Blink does not have.
func TestH_CallConfigRefusesAPath(t *testing.T) {
	for _, options := range []string{
		`"platform":"blink","join_link":"1","credentials_path":"../box.json"`,
		`"platform":"blink","join_link":"1","credentials_path":"/etc/shadow"`,
		`"platform":"blink","join_link":"1","credentials_path":"C:\\x"`,
		`"platform":"vk","join_link":"a","credentials_path":"a/b"`,
		`"platform":"blink","join_link":"1","mode":"audio"`,
	} {
		for _, config := range []string{
			`{"inbounds": [{"type": "call", "tag": "in", ` + options + `}]}`,
			`{"outbounds": [{"type": "call", "tag": "out", ` + options + `}]}`,
		} {
			_, _, _, err := hNewBox(t, config)
			require.ErrorContains(t, err, "call: ", config)
		}
	}
}
