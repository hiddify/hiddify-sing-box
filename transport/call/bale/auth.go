package bale

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/sagernet/sing-box/transport/call/common"
	N "github.com/sagernet/sing/common/network"

	"google.golang.org/protobuf/encoding/protowire"
)

const (
	authService   = "bale.auth.v1.Auth"
	sessionPrefix = "bale1:"
)

var (
	// ErrSignUpRequired is returned when the phone number is not registered yet on Bale.
	ErrSignUpRequired = errors.New("bale: phone number is not registered; sign up required")
	// ErrTwoFactorRequired is returned when the Bale account requires a 2FA password.
	ErrTwoFactorRequired = errors.New("bale: two-factor password required")
)

// SavedCookie serializes an HTTP cookie for portable Bale session storage.
type SavedCookie struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Domain string `json:"domain,omitempty"`
	Path   string `json:"path,omitempty"`
}

// SessionData holds the persisted Bale credentials (JWT and/or session cookies).
type SessionData struct {
	JWT     string        `json:"jwt,omitempty"`
	UserID  int32         `json:"user_id,omitempty"`
	Phone   string        `json:"phone,omitempty"`
	Cookies []SavedCookie `json:"cookies,omitempty"`
}

// AuthState holds the pending OTP transaction returned by StartAuth.
type AuthState struct {
	Phone           string
	TransactionHash string
	IsRegistered    bool
	client          *Client
}

// Encode serializes SessionData into a portable "bale1:..." token for config files.
func (s SessionData) Encode() (string, error) {
	if s.JWT == "" && len(s.Cookies) == 0 {
		return "", fmt.Errorf("bale: empty session credentials")
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	return sessionPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// ParseSession decodes a "bale1:..." session string or raw JSON SessionData.
func ParseSession(raw string) (*SessionData, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("bale: empty session")
	}
	if strings.HasPrefix(s, sessionPrefix) {
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, sessionPrefix))
		if err != nil {
			return nil, fmt.Errorf("bale: decode session: %w", err)
		}
		s = string(b)
	}
	var out SessionData
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return nil, fmt.Errorf("bale: parse session: %w", err)
	}
	if out.JWT == "" && len(out.Cookies) == 0 {
		return nil, fmt.Errorf("bale: session missing jwt and cookies")
	}
	return &out, nil
}

func (s *SessionData) httpCookies() []*http.Cookie {
	out := make([]*http.Cookie, 0, len(s.Cookies))
	for _, c := range s.Cookies {
		if c.Name == "" {
			continue
		}
		path := c.Path
		if path == "" {
			path = "/"
		}
		out = append(out, &http.Cookie{
			Name:   c.Name,
			Value:  c.Value,
			Domain: c.Domain,
			Path:   path,
		})
	}
	return out
}

// ResolveSession loads Bale credentials from the explicit session string or cookies.
func ResolveSession(sessionStr, cookieStr string) (*SessionData, error) {
	if strings.TrimSpace(sessionStr) != "" {
		return ParseSession(sessionStr)
	}
	if v := common.CookieValue(cookieStr, "bale_session"); v != "" {
		return ParseSession(v)
	}
	if cookieStr != "" {
		var saved []SavedCookie
		var jwt string
		for _, part := range strings.Split(cookieStr, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			name, val, ok := strings.Cut(part, "=")
			if !ok {
				continue
			}
			name = strings.TrimSpace(name)
			val = strings.TrimSpace(val)
			if name == "" {
				continue
			}
			if name == "token_bale" && jwt == "" {
				jwt = val
			}
			saved = append(saved, SavedCookie{Name: name, Value: val, Path: "/"})
		}
		if jwt != "" || len(saved) > 0 {
			return &SessionData{JWT: jwt, Cookies: saved}, nil
		}
	}
	return nil, fmt.Errorf("bale: missing session (run `sing-box tools call-auth -p bale` to register/sign in and set `session` in config)")
}

// StartAuth sends an SMS verification code to phone via bale.auth.v1.Auth/StartPhoneAuth.
func StartAuth(ctx context.Context, phone string, dialer N.Dialer) (*AuthState, error) {
	phoneInt, normDigits, err := NormalizePhone(phone)
	if err != nil {
		return nil, err
	}
	var rnd [16]byte
	_, _ = rand.Read(rnd[:])
	devHash := sha256.Sum256(rnd[:])

	var req []byte
	req = appendVarint(req, 1, uint64(phoneInt))
	req = appendVarint(req, 2, WebAppID)
	req = appendString(req, 3, WebAPIKey)
	req = appendBytes(req, 4, devHash[:])
	req = appendString(req, 5, "Chrome Windows")
	req = appendString(req, 7, "en")
	req = appendVarint(req, 9, 1) // SEND_CODE_TYPE_DEFAULT / SMS

	client := newClient(dialer, nil, "")
	respBytes, err := client.unary(ctx, authService, "StartPhoneAuth", req)
	if err != nil {
		return nil, err
	}

	txHash, isRegistered, err := decodeStartPhoneAuthResponse(respBytes)
	if err != nil {
		return nil, err
	}
	if txHash == "" {
		return nil, fmt.Errorf("bale: StartPhoneAuth returned empty transaction_hash")
	}
	return &AuthState{
		Phone:           normDigits,
		TransactionHash: txHash,
		IsRegistered:    isRegistered,
		client:          client,
	}, nil
}

// ValidateCode verifies the OTP code via bale.auth.v1.Auth/ValidateCode.
// Returns ErrSignUpRequired when the phone number is not registered yet, or
// ErrTwoFactorRequired when 2FA password verification is needed.
func ValidateCode(ctx context.Context, state *AuthState, code string) (string, error) {
	if state == nil || state.client == nil {
		return "", fmt.Errorf("bale: invalid auth state")
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return "", fmt.Errorf("bale: empty verification code")
	}
	var req []byte
	req = appendString(req, 1, state.TransactionHash)
	req = appendString(req, 2, code)
	req = appendBoolValue(req, 3, true) // is_jwt = true
	req = appendVarint(req, 5, 1)       // language = FA

	respBytes, err := state.client.unary(ctx, authService, "ValidateCode", req)
	if err != nil {
		msg := strings.ToUpper(err.Error())
		switch {
		case strings.Contains(msg, "PASSWORD"):
			return "", ErrTwoFactorRequired
		case strings.Contains(msg, "SIGN_UP") || strings.Contains(msg, "NOT_REGISTERED") || !state.IsRegistered:
			if strings.Contains(msg, "SIGN_UP") || strings.Contains(msg, "NOT_REGISTERED") || strings.Contains(msg, "USER_NOT_FOUND") {
				return "", ErrSignUpRequired
			}
		}
		return "", err
	}
	if !state.IsRegistered && len(respBytes) == 0 {
		return "", ErrSignUpRequired
	}
	return finalizeAuthSession(state, respBytes)
}

// ValidatePassword completes 2FA login via bale.auth.v1.Auth/ValidatePassword.
func ValidatePassword(ctx context.Context, state *AuthState, password string) (string, error) {
	if state == nil || state.client == nil {
		return "", fmt.Errorf("bale: invalid auth state")
	}
	var req []byte
	req = appendString(req, 1, state.TransactionHash)
	req = appendString(req, 2, password)
	req = appendBoolValue(req, 3, true)
	req = appendVarint(req, 4, 1)

	respBytes, err := state.client.unary(ctx, authService, "ValidatePassword", req)
	if err != nil {
		return "", err
	}
	return finalizeAuthSession(state, respBytes)
}

// SignUp creates a new Bale account after ValidateCode returns ErrSignUpRequired.
func SignUp(ctx context.Context, state *AuthState, name string) (string, error) {
	if state == nil || state.client == nil {
		return "", fmt.Errorf("bale: invalid auth state")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Hiddify"
	}
	var req []byte
	req = appendString(req, 1, state.TransactionHash)
	req = appendString(req, 2, name)
	req = appendVarint(req, 3, 0) // sex unknown
	req = appendVarint(req, 5, 1) // language

	respBytes, err := state.client.unary(ctx, authService, "SignUp", req)
	if err != nil {
		return "", err
	}
	return finalizeAuthSession(state, respBytes)
}

func finalizeAuthSession(state *AuthState, respBytes []byte) (string, error) {
	userID, jwt, err := decodeAuthResponse(respBytes)
	if err != nil {
		return "", err
	}
	var cookies []SavedCookie
	for _, c := range state.client.exportedCookies() {
		cookies = append(cookies, SavedCookie{
			Name:   c.Name,
			Value:  c.Value,
			Domain: c.Domain,
			Path:   c.Path,
		})
	}
	sess := SessionData{
		JWT:     jwt,
		UserID:  userID,
		Phone:   state.Phone,
		Cookies: cookies,
	}
	return sess.Encode()
}

func decodeStartPhoneAuthResponse(b []byte) (txHash string, isRegistered bool, err error) {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return "", false, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			v, vn := protowire.ConsumeString(b)
			if vn < 0 {
				return "", false, protowire.ParseError(vn)
			}
			txHash = v
			b = b[vn:]
		case num == 2 && typ == protowire.VarintType:
			v, vn := protowire.ConsumeVarint(b)
			if vn < 0 {
				return "", false, protowire.ParseError(vn)
			}
			isRegistered = v != 0
			b = b[vn:]
		default:
			vn := protowire.ConsumeFieldValue(num, typ, b)
			if vn < 0 {
				return "", false, protowire.ParseError(vn)
			}
			b = b[vn:]
		}
	}
	return txHash, isRegistered, nil
}

func decodeAuthResponse(b []byte) (userID int32, jwt string, err error) {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return 0, "", protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 2 && typ == protowire.BytesType:
			msg, vn := protowire.ConsumeBytes(b)
			if vn < 0 {
				return 0, "", protowire.ParseError(vn)
			}
			userID = decodeUserID(msg)
			b = b[vn:]
		case num == 4 && typ == protowire.BytesType:
			msg, vn := protowire.ConsumeBytes(b)
			if vn < 0 {
				return 0, "", protowire.ParseError(vn)
			}
			if s, derr := decodeStringValue(msg); derr == nil {
				jwt = s
			}
			b = b[vn:]
		default:
			vn := protowire.ConsumeFieldValue(num, typ, b)
			if vn < 0 {
				return 0, "", protowire.ParseError(vn)
			}
			b = b[vn:]
		}
	}
	return userID, jwt, nil
}

func decodeUserID(b []byte) int32 {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return 0
		}
		b = b[n:]
		if num == 1 && typ == protowire.VarintType {
			v, vn := protowire.ConsumeVarint(b)
			if vn < 0 {
				return 0
			}
			return int32(v)
		}
		vn := protowire.ConsumeFieldValue(num, typ, b)
		if vn < 0 {
			return 0
		}
		b = b[vn:]
	}
	return 0
}
