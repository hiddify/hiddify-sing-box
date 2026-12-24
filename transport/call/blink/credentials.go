package blink

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/sagernet/sing-box/transport/call/common"
	"github.com/sagernet/sing/common/logger"
)

const (
	AccessTokenEntry          = "blink_access_token"
	AccessTokenExpiresAtEntry = "blink_access_token_expires_at"
	RefreshTokenEntry         = "blink_refresh_token"
	accessTokenRefreshMargin  = time.Hour
	loginDefaultTTL           = 600
	loginRenewFraction        = 0.8
)

var loginPollInterval = 5 * time.Second

// refreshAccess: a refresh token works once, and two calls may share a file. The second waits, and
// finds the new tokens in it.
var refreshAccess sync.Mutex

// credentials is the Blink account of one call. Its tokens are never logged.
type credentials struct {
	ctx    context.Context
	file   *common.CredentialsFile // nil: the tokens are only in the config, and there is no login
	client *http.Client
	logger logger.ContextLogger
	tokens TokenPair
}

// newCredentials reads the account from the file, else from cookies, and logs in when neither has one.
func newCredentials(ctx context.Context, name, cookies string, client *http.Client, logger logger.ContextLogger) (*credentials, error) {
	account := &credentials{ctx: ctx, client: client, logger: logger}
	if name != "" {
		file, err := common.NewCredentialsFile(ctx, name)
		if err != nil {
			return nil, err
		}
		account.file = file
		if account.tokens, err = account.stored(); err != nil {
			return nil, err
		}
	}
	if account.tokens.empty() {
		account.tokens = parseTokens(func(name string) string { return common.CookieValue(cookies, name) })
	}
	if !account.tokens.empty() {
		return account, nil
	}
	if account.file == nil {
		return nil, fmt.Errorf("blink: set credentials_path, or put %s in cookies", RefreshTokenEntry)
	}
	return account, account.login()
}

func (c *credentials) connectCall(chatID int64) (CallConnection, error) {
	return withAccessToken(c, "calls connect", func(accessToken string) (CallConnection, error) {
		return ConnectCall(c.ctx, c.client, accessToken, chatID)
	})
}

func (c *credentials) resolveChatID(room string) (int64, error) {
	inviteKey, isInvite := ParseInviteKey(room)
	if !isInvite {
		return ParseChatID(room)
	}
	return withAccessToken(c, "invite preview", func(accessToken string) (int64, error) {
		return FetchInviteChatID(c.ctx, c.client, accessToken, inviteKey)
	})
}

func (c *credentials) createChat(name string) (int64, error) {
	return withAccessToken(c, "group chat create", func(accessToken string) (int64, error) {
		accountID, err := FetchAccountID(c.ctx, c.client, accessToken)
		if err != nil {
			return 0, err
		}
		return CreateGroupChat(c.ctx, c.client, accessToken, accountID, name)
	})
}

func (c *credentials) accessToken() (string, error) {
	if c.tokens.Token != "" && (c.tokens.TokenExpiresAt == 0 || c.tokens.fresh() || c.tokens.RefreshToken == "") {
		return c.tokens.Token, nil
	}
	if err := c.refresh(); err != nil {
		return "", err
	}
	return c.tokens.Token, nil
}

func (c *credentials) refresh() error {
	refreshAccess.Lock()
	defer refreshAccess.Unlock()
	if c.file != nil {
		stored, err := c.stored()
		if err != nil {
			c.logger.Debug("blink: could not read the credentials again: ", err)
		} else if stored.RefreshToken != "" && stored.RefreshToken != c.tokens.RefreshToken {
			c.tokens = stored
			if stored.fresh() {
				return nil
			}
		}
	}
	if c.tokens.RefreshToken == "" {
		return fmt.Errorf("blink: missing %s", RefreshTokenEntry)
	}
	tokens, err := RefreshTokens(c.ctx, c.client, c.tokens.RefreshToken)
	if err != nil {
		return err
	}
	c.updateTokens(tokens)
	return nil
}

func (c *credentials) stored() (TokenPair, error) {
	entries, err := c.file.Load()
	if err != nil {
		return TokenPair{}, err
	}
	return parseTokens(func(name string) string {
		for _, entry := range entries {
			if entry.Name == name {
				return entry.Value
			}
		}
		return ""
	}), nil
}

// updateTokens takes new tokens. When they cannot be saved they still serve this run.
func (c *credentials) updateTokens(tokens TokenPair) {
	c.tokens = tokens
	if c.file == nil {
		return
	}
	err := c.file.Save([]common.Credential{
		{Name: AccessTokenEntry, Value: tokens.Token},
		{Name: AccessTokenExpiresAtEntry, Value: strconv.FormatInt(tokens.TokenExpiresAt, 10)},
		{Name: RefreshTokenEntry, Value: tokens.RefreshToken},
	})
	if err != nil {
		c.logger.Error("blink: the login is not saved and will be asked again: ", err)
	}
}

// login waits until the user has opened the link of the log in the Blink app, or ctx ends.
func (c *credentials) login() error {
	for c.ctx.Err() == nil {
		request, err := RequestLogin(c.ctx, c.client)
		if err != nil {
			return err
		}
		c.logger.Info("call[blink]: log in: open this link on the phone with the Blink app: ", LoginLink(request.WAT))
		lifetime := request.TTL
		if lifetime <= 0 {
			lifetime = loginDefaultTTL
		}
		renewAt := time.Now().Add(time.Duration(float64(lifetime) * loginRenewFraction * float64(time.Second)))
		for time.Now().Before(renewAt) {
			select {
			case <-c.ctx.Done():
				return c.ctx.Err()
			case <-time.After(loginPollInterval):
			}
			tokens, err := PollLogin(c.ctx, c.client, request.WAT)
			if err == nil {
				c.updateTokens(tokens)
				return nil
			}
			if !errors.Is(err, ErrLoginPending) {
				c.logger.Debug("blink: login poll: ", err)
			}
		}
		c.logger.Debug("blink: login link expired, requesting a new one")
	}
	return c.ctx.Err()
}

func withAccessToken[T any](c *credentials, operation string, request func(accessToken string) (T, error)) (T, error) {
	var empty T
	accessToken, err := c.accessToken()
	var result T
	if err == nil {
		result, err = request(accessToken)
	}
	if !IsUnauthorized(err) {
		return result, err
	}
	if c.tokens.RefreshToken != "" && accessToken != "" { // else the refresh itself was refused
		c.logger.Debug("blink: ", operation, " returned 401, refreshing tokens")
		if err = c.refresh(); err == nil {
			result, err = request(c.tokens.Token)
		}
	}
	if IsUnauthorized(err) && c.file != nil {
		if err = c.login(); err != nil {
			return empty, err
		}
		return request(c.tokens.Token)
	}
	return result, err
}

func parseTokens(value func(name string) string) TokenPair {
	expiresAt, _ := strconv.ParseInt(value(AccessTokenExpiresAtEntry), 10, 64)
	return TokenPair{
		Token:          value(AccessTokenEntry),
		TokenExpiresAt: expiresAt,
		RefreshToken:   value(RefreshTokenEntry),
	}
}

func (t TokenPair) empty() bool { return t.Token == "" && t.RefreshToken == "" }

func (t TokenPair) fresh() bool {
	return t.Token != "" && time.Until(time.Unix(t.TokenExpiresAt, 0)) > accessTokenRefreshMargin
}
