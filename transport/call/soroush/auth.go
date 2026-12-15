package soroush

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/transport/call/common"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

const sessionPrefix = "splus1:"

const tlAuthAuthorizationSignUpRequired uint32 = 0x44747e9a

// ErrSignUpRequired is returned by SignIn when the phone number is not yet registered on Soroush Plus.
var ErrSignUpRequired = errors.New("soroush: phone number is not registered; sign up required")

// ErrTwoFactorRequired is returned when the Soroush account has 2FA enabled.
var ErrTwoFactorRequired = errors.New("soroush: two-factor password required")

// SessionData holds the persisted MTProto session required to authenticate as a Soroush Plus user.
type SessionData struct {
	DCID    int    `json:"dc_id"`
	AuthKey []byte `json:"auth_key"`
	Salt    int64  `json:"salt"`
	Phone   string `json:"phone,omitempty"`
}

// AuthState holds the pending SMS verification state between SendCode and SignIn/SignUp.
type AuthState struct {
	Phone         string
	PhoneCodeHash string
	Session       SessionData
	CodeLength    int
}

// Encode serializes SessionData into a portable "splus1:..." string for config files.
func (s SessionData) Encode() (string, error) {
	if len(s.AuthKey) == 0 {
		return "", fmt.Errorf("soroush: empty auth key")
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	return sessionPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// ParseSession decodes a "splus1:..." session string or raw JSON SessionData.
func ParseSession(raw string) (*SessionData, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("soroush: empty session")
	}
	if strings.HasPrefix(s, sessionPrefix) {
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, sessionPrefix))
		if err != nil {
			return nil, fmt.Errorf("soroush: decode session: %w", err)
		}
		s = string(b)
	}
	var out SessionData
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return nil, fmt.Errorf("soroush: parse session: %w", err)
	}
	if len(out.AuthKey) == 0 {
		return nil, fmt.Errorf("soroush: session missing auth_key")
	}
	if out.DCID <= 0 {
		out.DCID = DefaultDC
	}
	return &out, nil
}

// ResolveSession loads a Soroush SessionData from either the explicit session/token field
// or the splus_session / session cookies.
func ResolveSession(sessionStr, cookieStr string) (*SessionData, error) {
	if strings.TrimSpace(sessionStr) != "" {
		return ParseSession(sessionStr)
	}
	for _, name := range CookieAllowlist {
		if v := common.CookieValue(cookieStr, name); v != "" {
			return ParseSession(v)
		}
	}
	return nil, fmt.Errorf("soroush: missing session (run `sing-box tools call-auth -p soroush` to register/sign in and set `session` in config)")
}

// SendCode starts Soroush Plus phone authentication/registration by requesting an SMS/app OTP code.
func SendCode(ctx context.Context, phone string, dialer N.Dialer, log logger.ContextLogger) (*AuthState, error) {
	normPhone, err := NormalizePhone(phone)
	if err != nil {
		return nil, err
	}
	dcID := DefaultDC
	var conn *mtConn
	for hop := 0; hop < 3; hop++ {
		conn, err = dialMTProto(ctx, dcID, nil, 0, dialer, log)
		if err != nil {
			return nil, err
		}
		var q tlWriter
		q.writeUint32(tlAuthSendCode)
		q.writeString(normPhone)
		q.writeInt32(APIID)
		q.writeString(APIHash)
		q.writeUint32(tlCodeSettings)
		q.writeInt32(0) // flags

		res, err := conn.invoke(ctx, q.bytes())
		if err != nil {
			var rpcErr *RPCError
			if errors.As(err, &rpcErr) && rpcErr.Code == 303 {
				if nextDC := parseMigrateDC(rpcErr.Message); nextDC > 0 && nextDC != dcID {
					conn.Close()
					dcID = nextDC
					continue
				}
			}
			conn.Close()
			return nil, fmt.Errorf("soroush: auth.sendCode: %w", err)
		}

		codeHash, codeLen, err := parseSentCode(res)
		sess := SessionData{
			DCID:    conn.dcID,
			AuthKey: conn.authKey,
			Salt:    conn.salt,
			Phone:   normPhone,
		}
		conn.Close()
		if err != nil {
			return nil, err
		}
		return &AuthState{
			Phone:         normPhone,
			PhoneCodeHash: codeHash,
			Session:       sess,
			CodeLength:    codeLen,
		}, nil
	}
	return nil, fmt.Errorf("soroush: auth.sendCode: too many DC redirects")
}

// SignIn completes Soroush Plus login using the OTP code received via SendCode.
// Returns ErrSignUpRequired if the phone number is not yet registered.
func SignIn(ctx context.Context, state *AuthState, code string, dialer N.Dialer, log logger.ContextLogger) (string, error) {
	if state == nil {
		return "", fmt.Errorf("soroush: nil auth state")
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return "", fmt.Errorf("soroush: empty verification code")
	}
	conn, err := dialMTProto(ctx, state.Session.DCID, state.Session.AuthKey, state.Session.Salt, dialer, log)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	var q tlWriter
	q.writeUint32(tlAuthSignIn)
	q.writeInt32(1) // flags.0 = phone_code
	q.writeString(state.Phone)
	q.writeString(state.PhoneCodeHash)
	q.writeString(code)

	res, err := conn.invoke(ctx, q.bytes())
	if err != nil {
		var rpcErr *RPCError
		if errors.As(err, &rpcErr) {
			switch {
			case strings.Contains(rpcErr.Message, "PHONE_NUMBER_UNOCCUPIED"):
				return "", ErrSignUpRequired
			case strings.Contains(rpcErr.Message, "SESSION_PASSWORD_NEEDED"):
				return "", ErrTwoFactorRequired
			}
		}
		return "", fmt.Errorf("soroush: auth.signIn: %w", err)
	}
	if len(res) >= 4 {
		rd := newTLReader(res)
		if ctor, err := rd.readUint32(); err == nil && ctor == tlAuthAuthorizationSignUpRequired {
			return "", ErrSignUpRequired
		}
	}
	state.Session.Salt = conn.salt
	return state.Session.Encode()
}

// SignUp registers a new Soroush Plus account after SignIn returns ErrSignUpRequired.
func SignUp(ctx context.Context, state *AuthState, firstName, lastName string, dialer N.Dialer, log logger.ContextLogger) (string, error) {
	if state == nil {
		return "", fmt.Errorf("soroush: nil auth state")
	}
	firstName = strings.TrimSpace(firstName)
	if firstName == "" {
		firstName = "Hiddify"
	}
	conn, err := dialMTProto(ctx, state.Session.DCID, state.Session.AuthKey, state.Session.Salt, dialer, log)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	var q tlWriter
	q.writeUint32(tlAuthSignUp)
	q.writeString(state.Phone)
	q.writeString(state.PhoneCodeHash)
	q.writeString(firstName)
	q.writeString(strings.TrimSpace(lastName))

	if _, err := conn.invoke(ctx, q.bytes()); err != nil {
		return "", fmt.Errorf("soroush: auth.signUp: %w", err)
	}
	state.Session.Salt = conn.salt
	return state.Session.Encode()
}

func parseMigrateDC(msg string) int {
	for _, prefix := range []string{"PHONE_MIGRATE_", "NETWORK_MIGRATE_", "USER_MIGRATE_"} {
		if idx := strings.Index(msg, prefix); idx >= 0 {
			n, _ := strconv.Atoi(msg[idx+len(prefix):])
			return n
		}
	}
	return 0
}

func parseSentCode(b []byte) (phoneCodeHash string, codeLen int, err error) {
	rd := newTLReader(b)
	ctor, err := rd.readUint32()
	if err != nil {
		return "", 0, err
	}
	if ctor == tlAuthSentCodeSuccess {
		return "", 0, nil
	}
	if ctor != tlAuthSentCode {
		return "", 0, fmt.Errorf("soroush: unexpected auth.SentCode ctor 0x%08x", ctor)
	}
	if _, err := rd.readInt32(); err != nil { // flags
		return "", 0, err
	}
	codeLen, err = skipSentCodeType(rd)
	if err != nil {
		return "", 0, err
	}
	hash, err := rd.readString()
	if err != nil {
		return "", 0, fmt.Errorf("soroush: read phone_code_hash: %w", err)
	}
	return hash, codeLen, nil
}

func skipSentCodeType(rd *tlReader) (int, error) {
	ctor, err := rd.readUint32()
	if err != nil {
		return 0, err
	}
	switch ctor {
	case 0x3dbb5986, 0xc000bba2, 0x5353e5a7: // app, sms, call
		n, err := rd.readInt32()
		return int(n), err
	case 0xab03c6d9: // flashCall
		_, err := rd.readString()
		return 0, err
	case 0x82006484, 0xd9565c39: // missedCall, fragmentSms
		if _, err := rd.readString(); err != nil {
			return 0, err
		}
		n, err := rd.readInt32()
		return int(n), err
	case 0xf450f59b: // emailCode
		flags, err := rd.readInt32()
		if err != nil {
			return 0, err
		}
		if _, err := rd.readString(); err != nil {
			return 0, err
		}
		n, err := rd.readInt32()
		if err != nil {
			return 0, err
		}
		if flags&(1<<3) != 0 {
			_, _ = rd.readInt32()
		}
		if flags&(1<<4) != 0 {
			_, _ = rd.readInt32()
		}
		return int(n), nil
	case 0xa5491dea: // setUpEmailRequired
		_, err := rd.readInt32()
		return 0, err
	case 0xe57b1432: // firebaseSms
		flags, err := rd.readInt32()
		if err != nil {
			return 0, err
		}
		if flags&1 != 0 {
			if _, err := rd.readBytes(); err != nil {
				return 0, err
			}
		}
		if flags&2 != 0 {
			if _, err := rd.readString(); err != nil {
				return 0, err
			}
			if _, err := rd.readInt32(); err != nil {
				return 0, err
			}
		}
		n, err := rd.readInt32()
		return int(n), err
	default:
		return 0, fmt.Errorf("soroush: unknown auth.SentCodeType 0x%08x", ctor)
	}
}
