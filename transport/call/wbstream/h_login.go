package wbstream

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/sagernet/sing-box/transport/call/common"
	"github.com/sagernet/sing/common/logger"
)

// creatorLogin is the account a creator joins its room with. The site keeps the access token it
// uses in wb_access_token, so that is used as it is when the cookies have it. The way from before,
// asking slide-v3 for a token with the wbx-refresh and __wb_device_id cookies, stays for the
// configs that have only those, and for a token that is no longer accepted.
type creatorLogin struct {
	client       *http.Client
	cookieHeader string // the cookies slide-v3 wants, rotated with each refresh
	deviceID     string
	bearer       string
	refreshed    bool // bearer came from slide-v3: it is sent with the cookies
	logger       logger.ContextLogger
}

func newCreatorLogin(client *http.Client, cookies string, logger logger.ContextLogger) (*creatorLogin, error) {
	login := &creatorLogin{
		client:       client,
		cookieHeader: common.FilterCookies(cookies, WBStreamCookieAllowlist),
		deviceID:     common.CookieValue(cookies, "__wb_device_id"),
		bearer:       common.CookieValue(cookies, AccessTokenEntry),
		logger:       logger,
	}
	if login.bearer == "" && login.deviceID == "" {
		return nil, fmt.Errorf("wbstream: cookies have neither %s nor __wb_device_id, log in to WB Stream and export them again", AccessTokenEntry)
	}
	return login, nil
}

// join joins the room, or makes one when roomID is empty.
func (l *creatorLogin) join(roomID string) (string, string, string, string, error) {
	var tokenErr error
	if l.bearer != "" {
		cookies := ""
		if l.refreshed {
			cookies = l.cookieHeader
		}
		room, roomToken, accessToken, serverURL, err := AuthAsLoggedIn(l.client, cookies, l.bearer, roomID, "Creator")
		if err == nil || l.deviceID == "" {
			return room, roomToken, accessToken, serverURL, err
		}
		tokenErr = err
		l.logger.Warn(fmt.Sprintf("wbstream: the access token failed: %v, asking for a new one", err))
	}
	bearer, rotated, err := RefreshAccessToken(l.client, l.cookieHeader, l.deviceID)
	if err != nil {
		return "", "", "", "", errors.Join(tokenErr, fmt.Errorf("slide-v3 refresh: %w", err))
	}
	l.cookieHeader = mergeCookies(l.cookieHeader, rotated)
	l.bearer, l.refreshed = bearer, true
	return AuthAsLoggedIn(l.client, l.cookieHeader, l.bearer, roomID, "Creator")
}
