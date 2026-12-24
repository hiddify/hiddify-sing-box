package wbstream

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

// hWBStream plays the site: it takes one access token, and slide-v3 gives it for the refresh cookie.
type hWBStream struct {
	valid string
	calls []string
}

func (s *hWBStream) RoundTrip(request *http.Request) (*http.Response, error) {
	s.calls = append(s.calls, request.URL.Path)
	reply := func(status int, value any) (*http.Response, error) {
		content, _ := json.Marshal(value)
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(content))), Request: request}, nil
	}
	if strings.Contains(request.URL.Path, "slide-v3") {
		if !strings.Contains(request.Header.Get("Cookie"), "wbx-refresh=good") {
			return reply(401, nil)
		}
		return reply(200, map[string]any{"payload": map[string]string{"access_token": s.valid, "sticker": "sticker"}})
	}
	if request.Header.Get("Authorization") != "Bearer "+s.valid {
		return reply(401, nil)
	}
	switch {
	case strings.HasSuffix(request.URL.Path, "/v2/room"):
		return reply(200, createRoomResponse{RoomID: "room"})
	case strings.HasSuffix(request.URL.Path, "/connection-details"):
		return reply(200, connectionDetailsResponse{RoomToken: "room-token", ServerURL: "wss://server"})
	}
	return reply(200, map[string]any{})
}

func (s *hWBStream) refreshes() (count int) {
	for _, call := range s.calls {
		if strings.Contains(call, "slide-v3") && !strings.Contains(call, "confirm") {
			count++
		}
	}
	return
}

// The site now keeps its access token in wb_access_token. A config with the older cookies still
// logs in as before, and so does one whose access token has run out.
func TestH_WBStreamCreatorLogin(t *testing.T) {
	for name, test := range map[string]struct {
		cookies   string
		refreshes int
		fails     bool
	}{
		"access token":                {"wb_access_token=valid", 0, false},
		"old cookies":                 {"wbx-refresh=good; __wb_device_id=device", 1, false},
		"expired, with old cookies":   {"wb_access_token=old; wbx-refresh=good; __wb_device_id=device", 1, false},
		"expired, no way to renew it": {"wb_access_token=old", 0, true},
		"all expired":                 {"wb_access_token=old; wbx-refresh=bad; __wb_device_id=device", 1, true},
	} {
		t.Run(name, func(t *testing.T) {
			site := &hWBStream{valid: "valid"}
			login, err := newCreatorLogin(&http.Client{Transport: site}, test.cookies, logger.NOP())
			require.NoError(t, err)
			room, roomToken, _, server, err := login.join("")
			require.Equal(t, test.refreshes, site.refreshes(), site.calls)
			if test.fails {
				require.Error(t, err)
				require.NotContains(t, err.Error(), "wbx-refresh=")
				return
			}
			require.NoError(t, err)
			require.Equal(t, []string{"room", "room-token", "wss://server"}, []string{room, roomToken, server})
		})
	}
	_, err := newCreatorLogin(http.DefaultClient, "other=1", logger.NOP())
	require.ErrorContains(t, err, AccessTokenEntry)
}
