package openconnect

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-openconnect"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

const (
	hUsernameForm = `<form method="post" action="/auth"><input type="text" name="username" label="Username:"/></form>`
	hPasswordForm = `<form method="post" action="/auth"><input type="password" name="password" label="Password:"/></form>`
)

var hSubmitted = regexp.MustCompile(`<(username|password)>([^<]*)</`)

// hServer is the login of an ocserv: the user name, then the password in a form of its own. After
// the right password it shows afterLogin.
func hServer(t *testing.T, afterLogin string) *httptest.Server {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		content := "<message>Please enter your username.</message>" + hUsernameForm
		if submitted := hSubmitted.FindStringSubmatch(string(body)); submitted != nil {
			switch {
			case submitted[1] == "username":
				content = "<message>Please enter your password.</message>" + hPasswordForm
			case submitted[2] == "right":
				content = afterLogin
			default:
				content = "<message>Login failed.\nPlease enter your password.</message>" + hPasswordForm
			}
		}
		fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="auth-request"><auth id="main">%s</auth></config-auth>`, content)
	}))
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func hStart(t *testing.T, server *httptest.Server, options openconnect.ClientOptions) *Endpoint {
	ctx, cancel := context.WithCancel(t.Context())
	options.Context = ctx
	options.Server = server.URL
	options.Dialer = N.SystemDialer
	client, err := openconnect.NewClient(options)
	require.NoError(t, err)
	e := &Endpoint{
		endpointBase:  endpointBase{logger: log.NewNOPFactory().NewLogger("")},
		loopContext:   ctx,
		clientOptions: options,
		client:        client,
		statusUpdated: make(chan struct{}),
	}
	e.state.Store(new(clientState))
	require.Equal(t, adapter.StatusConnecting, e.Status(), "not ready while it connects")
	require.NoError(t, client.Start())
	go e.readLoop(ctx)
	t.Cleanup(func() {
		cancel()
		_ = client.Close()
	})
	return e
}

func hStatusError(t *testing.T, e *Endpoint) string {
	require.Eventually(t, func() bool { return e.StatusError() != nil }, 10*time.Second, 10*time.Millisecond)
	require.Equal(t, adapter.StatusFailed, e.Status())
	return e.StatusError().Error()
}

func TestH_OpenConnectSaysWhyItDoesNotSignIn(t *testing.T) {
	const otp = "<message>Please enter your OTP password.</message>" + hPasswordForm
	for name, test := range map[string]struct {
		username, password string
		asked              bool // another user name and password answer it
		contains           string
	}{
		"no credentials": {asked: true, contains: "asks for a user name and password"},
		"no password":    {username: "alice", asked: true, contains: "asks for a user name and password"},
		"wrong password": {username: "alice", password: "wrong", asked: true, contains: "rejected"},
		"one-time code":  {username: "alice", password: "right", contains: "OTP password"},
	} {
		t.Run(name, func(t *testing.T) {
			server := hServer(t, otp)
			e := hStart(t, server, openconnect.ClientOptions{
				Username: test.username, Password: test.password,
				TLSConfig: hPinned(t, hPin(server)),
			})
			text := hStatusError(t, e)
			require.Contains(t, text, "authentication failed")
			require.Contains(t, text, test.contains)
			require.Equal(t, !test.asked, strings.Contains(text, "authentication failed: dynamic challenge required"), text)
		})
	}
}

// A server that refuses the first request, before any sign-in, has not seen the user name and password: an
// ocserv in camouflage without its secret does. The user was asked for them again, for ever.
func TestH_OpenConnectRefusedBeforeSignIn(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		for _, xmlPost := range []bool{true, false} {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !xmlPost && r.Method == http.MethodPost {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.WriteHeader(status)
			}))
			t.Cleanup(server.Close)
			text := hStatusError(t, hStart(t, server, openconnect.ClientOptions{
				Username: "alice", Password: "right", TLSConfig: hPinned(t, hPin(server)),
			}))
			require.Contains(t, text, "authentication failed: dynamic challenge required")
			require.Contains(t, text, "camouflage secret")
			require.Contains(t, text, fmt.Sprint("HTTP ", status))
		}
	}
}

func hPin(server *httptest.Server) string {
	sum := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func hPinned(t *testing.T, pins ...string) openconnect.ClientTLSOptions {
	config, err := pinnedTLSConfig(nil, pins)
	require.NoError(t, err)
	return openconnect.ClientTLSOptions{Config: config}
}

// A server that changed its key: the error had no fingerprint, so the user was not asked again.
func TestH_OpenConnectChangedCertificateOffersTheNewOne(t *testing.T) {
	server := hServer(t, "")
	text := hStatusError(t, hStart(t, server, openconnect.ClientOptions{
		Username: "alice", Password: "wrong", TLSConfig: hPinned(t, "sha256:"+strings.Repeat("ab", 32)),
	}))
	require.Contains(t, text, "peer fingerprint mismatch")
	_, offered, found := strings.Cut(text, "peer-fingerprint ")
	require.True(t, found, text)
	require.Equal(t, hPin(server), "sha256:"+strings.ToLower(strings.ReplaceAll(offered, ":", "")))
}

func TestH_OpenConnectPins(t *testing.T) {
	certificate := hServer(t, "").Certificate()
	whole, key, key256 := sha1.Sum(certificate.Raw), sha1.Sum(certificate.RawSubjectPublicKeyInfo), sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	accepts := func(pins ...string) bool {
		config, err := pinnedTLSConfig(&tls.Config{ServerName: "x"}, pins)
		require.NoError(t, err)
		require.Equal(t, "x", config.ServerName)
		return config.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate}}) == nil
	}
	base64Key := "pin-sha256:" + base64.StdEncoding.EncodeToString(key256[:])
	for _, pin := range []string{
		hex.EncodeToString(whole[:]), strings.ToUpper(hex.EncodeToString(whole[:])), "sha1:" + hex.EncodeToString(key[:]),
		"sha256:" + hex.EncodeToString(key256[:]), "sha256:" + hex.EncodeToString(key256[:2]), base64Key,
		strings.TrimSuffix(base64Key, "="), base64Key[:30],
	} {
		require.True(t, accepts(pin), pin)
		require.True(t, accepts("sha256:"+strings.Repeat("ab", 32), pin), pin)
	}
	require.False(t, accepts("sha256:"+strings.Repeat("ab", 32)))
	require.False(t, accepts("sha1:"+hex.EncodeToString(key256[:20])))
	for _, pin := range []string{"", "sha256:", "sha256:abc", "sha256:" + strings.Repeat("a", 65), "md5:abcd", "zzzz", "pin-sha256:ab", "pin-sha256:ab==", "pin-sha256:ab%cd", base64Key + "A"} {
		_, err := pinnedTLSConfig(nil, []string{pin})
		require.Error(t, err, pin)
	}
	config, err := pinnedTLSConfig(nil, nil)
	require.NoError(t, err)
	require.Nil(t, config)
}

// The fingerprint the error offers is the one peer_fingerprint accepts.
func TestH_OpenConnectUntrustedCertificateCanBePinned(t *testing.T) {
	server := hServer(t, "")
	text := hStatusError(t, hStart(t, server, openconnect.ClientOptions{Username: "alice", Password: "wrong"}))
	require.Contains(t, text, "server certificate not trusted")
	_, offered, found := strings.Cut(text, "peer-fingerprint ")
	require.True(t, found, text)
	pin := "sha256:" + strings.ToLower(strings.ReplaceAll(offered, ":", ""))
	require.Equal(t, hPin(server), pin)

	text = hStatusError(t, hStart(t, server, openconnect.ClientOptions{
		Username: "alice", Password: "wrong", TLSConfig: hPinned(t, pin),
	}))
	require.Contains(t, text, "authentication failed", "past the certificate")
}

func TestH_OpenConnectChallengesThatNeedAnotherAnswer(t *testing.T) {
	group := &openconnect.AuthChallenge{Form: &openconnect.AuthForm{Fields: []openconnect.AuthFormField{{
		Name: "group_list", Label: "GROUP:", Kind: openconnect.AuthFormFieldSelect,
		Options: []openconnect.AuthFormChoice{{Value: "staff", Label: "Staff"}, {Value: "guest"}},
	}}}}
	require.EqualError(t, challengeError(group, "alice", "pw", false), "authentication failed: dynamic challenge required: GROUP: Staff / guest")
	browser := &openconnect.AuthChallenge{Browser: &openconnect.BrowserRequest{URL: "https://sso.example.com"}}
	require.EqualError(t, challengeError(browser, "", "", false), "authentication failed: dynamic challenge required: sign in with a browser")

	// started over after a 403: the user name is filled in, the password is gone
	again := &openconnect.AuthChallenge{Form: &openconnect.AuthForm{Fields: []openconnect.AuthFormField{
		{Name: "username", Kind: openconnect.AuthFormFieldText, Value: "alice"}, {Name: "password", Kind: openconnect.AuthFormFieldPassword},
	}}}
	require.ErrorContains(t, challengeError(again, "alice", "pw", false), "authentication failed: the server refused")

	// one form for the password, which the client filled in, and the code
	both := &openconnect.AuthChallenge{Form: &openconnect.AuthForm{Fields: []openconnect.AuthFormField{
		{Name: "username", Kind: openconnect.AuthFormFieldText, Value: "alice"},
		{Name: "password", Kind: openconnect.AuthFormFieldPassword, Value: "pw"},
		{Name: "secondary_password", Label: "Code:", Kind: openconnect.AuthFormFieldPassword},
	}}}
	require.ErrorContains(t, challengeError(both, "alice", "pw", false), "dynamic challenge required")
}

func TestH_OpenConnectTerminalErrorText(t *testing.T) {
	certificate := E.Errors(openconnect.ErrAuthenticationFailed, E.New("gateway requested a TLS client certificate, but none was configured"))
	require.Contains(t, terminalErrorText(certificate), "authentication failed: dynamic challenge required")
	require.Equal(t, "unsupported", terminalErrorText(errors.New("unsupported")))
}

func TestH_OpenConnectOnDemandStaysReady(t *testing.T) {
	client, err := openconnect.NewClient(openconnect.ClientOptions{Context: t.Context(), Server: "vpn.example.com", Dialer: N.SystemDialer})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	require.Equal(t, adapter.StatusReady, (&Endpoint{client: client, onDemand: true}).Status(), "idle, and connected by the first dial")
}

// The user answers the form of the code: a wrong one is asked for again as a code, not as a wrong
// password, and the login goes on with the right one.
func TestH_OpenConnectOneTimeCode(t *testing.T) {
	accepted := make(chan struct{}, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var content string
		switch submitted := hSubmitted.FindStringSubmatch(string(body)); {
		case submitted == nil:
			content = "<message>Please enter your username.</message>" + hUsernameForm
		case submitted[1] == "username":
			content = "<message>Please enter your password.</message>" + hPasswordForm
		case submitted[2] == "right":
			content = "<message>Please enter your OTP password.</message>" + hPasswordForm
		case submitted[2] == "123456":
			select {
			case accepted <- struct{}{}:
			default:
			}
			w.WriteHeader(http.StatusInternalServerError)
			return
		default:
			content = "<message>Login failed.</message><error>Wrong code</error>" + hPasswordForm
		}
		fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="auth-request"><auth id="main">%s</auth></config-auth>`, content)
	}))
	server.StartTLS()
	t.Cleanup(server.Close)
	changes, unsubscribe := adapter.SubscribeAuthChallenge()
	defer unsubscribe()
	e := hStart(t, server, openconnect.ClientOptions{Username: "alice", Password: "right", TLSConfig: hPinned(t, hPin(server))})
	go e.watchAuthForms(t.Context())

	require.Contains(t, hStatusError(t, e), "OTP password")
	first := adapter.PendingAuthChallenge(e)
	require.NotNil(t, first)
	require.Len(t, first.Form.Fields, 1)
	select {
	case <-changes:
	case <-time.After(5 * time.Second):
		t.Fatal("nobody was told of the challenge")
	}
	answer := func(challenge *adapter.VPNAuthChallenge, code string) error {
		return e.CompleteAuthChallenge(challenge.ID, adapter.VPNAuthResponse{Form: &adapter.VPNAuthFormResponse{
			Values: map[string]string{challenge.Form.Fields[0].SubmissionKey: code},
		}})
	}
	require.NoError(t, answer(first, "000000"))
	require.ErrorIs(t, answer(first, "123456"), adapter.ErrNoPendingVPNAuthChallenge, "it was answered")
	var second *adapter.VPNAuthChallenge
	require.Eventually(t, func() bool {
		second = adapter.PendingAuthChallenge(e)
		return second != nil
	}, 10*time.Second, 10*time.Millisecond)
	require.NotEqual(t, first.ID, second.ID)
	require.ErrorContains(t, e.StatusError(), "authentication failed: dynamic challenge required: Wrong code")
	require.NoError(t, answer(second, "123456"))
	select {
	case <-accepted:
	case <-time.After(10 * time.Second):
		t.Fatal("the code did not reach the server")
	}
}

// The user picks a group before the server saw the password: when that is wrong, it is the password the
// server refused, not a code. Nor does an answer that came too late change what an error is about.
func TestH_OpenConnectWrongPasswordAfterTheGroup(t *testing.T) {
	const groupForm = `<form method="post" action="/auth"><select name="group_list" label="GROUP:"><option value="staff">Staff</option><option value="guest">Guest</option></select></form>`
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		content := "<message>Pick a group.</message>" + groupForm
		if submitted := hSubmitted.FindStringSubmatch(string(body)); submitted != nil {
			content = "<message>Login failed.</message><error>Wrong password</error>" + hPasswordForm
		} else if strings.Contains(string(body), "guest") {
			content = "<message>Please enter your password.</message>" + hPasswordForm
		}
		fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="auth-request"><auth id="main">%s</auth></config-auth>`, content)
	}))
	server.StartTLS()
	t.Cleanup(server.Close)
	e := hStart(t, server, openconnect.ClientOptions{Username: "alice", Password: "wrong", TLSConfig: hPinned(t, hPin(server))})

	require.Contains(t, hStatusError(t, e), "dynamic challenge required")
	group := adapter.PendingAuthChallenge(e)
	require.Len(t, group.Form.Fields, 1)
	answer := adapter.VPNAuthResponse{Form: &adapter.VPNAuthFormResponse{
		Values: map[string]string{group.Form.Fields[0].SubmissionKey: "guest"},
	}}
	require.ErrorIs(t, e.CompleteAuthChallenge("0", answer), adapter.ErrNoPendingVPNAuthChallenge)
	require.False(t, e.answered.Load())
	require.NoError(t, e.CompleteAuthChallenge(group.ID, answer))
	text := hStatusError(t, e)
	require.Contains(t, text, "authentication failed: ")
	require.NotContains(t, text, "dynamic challenge required")
}

func TestH_OpenConnectAsksForCode(t *testing.T) {
	username := openconnect.AuthFormField{Name: "username", Kind: openconnect.AuthFormFieldText, Value: "alice"}
	filled := openconnect.AuthFormField{Name: "password", Kind: openconnect.AuthFormFieldPassword, Value: "pw"}
	group := openconnect.AuthFormField{Name: "group_list", Kind: openconnect.AuthFormFieldSelect, Value: "staff"}
	for name, test := range map[string]struct {
		fields []openconnect.AuthFormField
		code   bool
	}{
		"a code":                         {[]openconnect.AuthFormField{{Name: "password", Kind: openconnect.AuthFormFieldPassword}}, true},
		"a code in plain text":           {[]openconnect.AuthFormField{{Name: "answer", Kind: openconnect.AuthFormFieldText}}, true},
		"a code along with the password": {[]openconnect.AuthFormField{username, filled, {Name: "secondary_password", Kind: openconnect.AuthFormFieldPassword}}, true},
		"a group":                        {[]openconnect.AuthFormField{group}, false},
		"a group with the password":      {[]openconnect.AuthFormField{group, username, filled}, false},
		"the password again":             {[]openconnect.AuthFormField{username, {Name: "password", Kind: openconnect.AuthFormFieldPassword}}, false},
	} {
		challenge := &openconnect.AuthChallenge{Form: &openconnect.AuthForm{Fields: test.fields}}
		require.Equal(t, test.code, asksForCode(challenge, "alice", "pw"), name)
	}
}

// A gateway with single sign-on: the page's cookie goes to the login that waits for it, and the gateway gets it.
func TestH_OpenConnectSignInOnAWebPage(t *testing.T) {
	const token = "ab+/=="
	accepted := make(chan string, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if submitted := regexp.MustCompile(`<sso-token>([^<]*)</`).FindStringSubmatch(string(body)); submitted != nil {
			select {
			case accepted <- submitted[1]:
			default:
			}
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="auth-request"><auth id="main">
<sso-v2-login>https://%[1]s/saml</sso-v2-login><sso-v2-login-final>https://%[1]s/done</sso-v2-login-final>
<sso-v2-token-cookie-name>token</sso-v2-token-cookie-name><sso-v2-error-cookie-name>error</sso-v2-error-cookie-name>
<form method="post" action="/auth"><input type="sso" name="sso-token"/></form></auth></config-auth>`, r.Host)
	}))
	server.StartTLS()
	t.Cleanup(server.Close)
	e := hStart(t, server, openconnect.ClientOptions{TLSConfig: hPinned(t, hPin(server))})

	require.Contains(t, hStatusError(t, e), "sign in with a browser")
	pending := adapter.PendingAuthChallenge(e)
	require.Equal(t, server.URL+"/saml", pending.Browser.URL)
	require.Equal(t, []string{"token"}, pending.Browser.Cookies.Names)
	answer := func(finalURL string) error {
		return e.CompleteAuthChallenge(pending.ID, adapter.VPNAuthResponse{Browser: &adapter.VPNBrowserResult{
			FinalURL: finalURL, Cookies: []adapter.VPNBrowserCookie{{Name: "token", Value: token}},
		}})
	}
	require.Error(t, answer(server.URL+"/elsewhere"))
	require.NoError(t, answer(pending.Browser.Cookies.FinalURL))
	select {
	case got := <-accepted:
		require.Equal(t, token, got)
	case <-time.After(10 * time.Second):
		t.Fatal("the token did not reach the server")
	}
}
