package vk

import (
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/transport/call/tunnel"
	"github.com/sagernet/sing-box/transport/call/tunnel/rtc"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

// The API is asked where VK's web client asks it. When that fails for another reason than what was
// asked for, it is asked as before, and the later calls go there at once.
func TestH_VKMethodsFallBack(t *testing.T) {
	good := map[string]any{"response": map[string]any{}}
	refused := func(code float64) map[string]any {
		return map[string]any{"error": map[string]any{
			"error_code": code, "error_msg": "refused",
			"request_params": []any{map[string]any{"key": "vk_join_link", "value": "the-link"}},
		}}
	}
	for name, test := range map[string]struct {
		answer    map[string]any
		err       error
		fallsBack bool
	}{
		"answer":             {answer: good},
		"captcha":            {answer: refused(14)},
		"token not accepted": {answer: refused(vkErrorAuth), fallsBack: true},
		"not the API":        {answer: map[string]any{"html": "page"}, fallsBack: true},
		"no connection":      {err: errors.New("refused"), fallsBack: true},
	} {
		t.Run(name, func(t *testing.T) {
			var asked []string
			methods := &vkMethods{config: &vkAuthConfig{}, token: "token", logger: logger.NOP()}
			methods.post = func(target string, form url.Values, headers map[string]string) (map[string]any, error) {
				asked = append(asked, target)
				require.Equal(t, "the-link", form.Get("vk_join_link"))
				require.NotContains(t, target, "token")
				if strings.HasPrefix(target, vkLegacyMethodBase) {
					require.Equal(t, "Bearer token", headers["Authorization"])
					return good, nil
				}
				require.Equal(t, "token", form.Get("access_token"))
				return test.answer, test.err
			}
			for range 2 {
				result, err := methods.call("calls.getCallPreview", url.Values{"vk_join_link": {"the-link"}})
				require.NoError(t, err)
				if test.fallsBack {
					require.Equal(t, good, result)
				} else {
					require.Equal(t, test.answer, result)
				}
			}
			if test.fallsBack {
				require.Len(t, asked, 3)
				require.True(t, strings.HasPrefix(asked[2], vkLegacyMethodBase))
			} else {
				require.Len(t, asked, 2)
			}
		})
	}
	require.NotContains(t, vkError(refused(5)["error"].(map[string]any)).Error(), "the-link")
}

// The creator finds out from the first message whether the joiner runs KCP. A joiner that does not,
// as all before, gets the plain tunnel. The message itself is not lost.
func TestH_VKRelayFindsOutKCP(t *testing.T) {
	plain := tunnel.EncodeFrame(7, tunnel.MsgConnect, []byte("example.com:443"))
	segment := make([]byte, 24) // an empty KCP segment: its first field is no frame length
	copy(segment, []byte{1, 0, 0, 0, 82, 0, 0, 1})
	for name, test := range map[string]struct {
		first []byte
		kcp   bool
	}{"plain": {plain, false}, "kcp": {segment, true}} {
		t.Run(name, func(t *testing.T) {
			var connected []tunnel.DataTunnel
			var received [][]byte
			relay := NewTunnelRelay(nil, logger.NOP())
			relay.tun = rtc.NewVP8DataTunnel(nil, hObfuscator(t), logger.NOP())
			relay.OnConnected = func(active tunnel.DataTunnel) {
				connected = append(connected, active)
				active.SetOnData(func(data []byte) { received = append(received, data) })
			}
			relay.activate(test.first)
			relay.activate(test.first) // a second track's first message finds it done
			require.Len(t, connected, 1)
			_, isKCP := connected[0].(*rtc.MultiTrackKCPTunnel)
			require.Equal(t, test.kcp, isKCP)
			if !test.kcp {
				require.Equal(t, [][]byte{plain}, received)
			}
			relay.reliableTunnel, relay.tun = nil, nil // never started
			relay.Close()
		})
	}
}
