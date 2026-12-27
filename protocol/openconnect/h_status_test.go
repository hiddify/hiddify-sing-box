package openconnect

import (
	"context"
	"crypto/sha256"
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
				TLSConfig: openconnect.ClientTLSOptions{PeerFingerprints: []string{hPin(server)}},
			})
			text := hStatusError(t, e)
			require.Contains(t, text, "authentication failed")
			require.Contains(t, text, test.contains)
			require.Equal(t, !test.asked, strings.Contains(text, "authentication failed: dynamic challenge required"), text)
		})
	}
}

func hPin(server *httptest.Server) string {
	sum := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:])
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
		Username: "alice", Password: "wrong", TLSConfig: openconnect.ClientTLSOptions{PeerFingerprints: []string{pin}},
	}))
	require.Contains(t, text, "authentication failed", "past the certificate")
}

func TestH_OpenConnectChallengesThatNeedAnotherAnswer(t *testing.T) {
	group := &openconnect.AuthChallenge{Form: &openconnect.AuthForm{Fields: []openconnect.AuthFormField{{
		Name: "group_list", Label: "GROUP:", Kind: openconnect.AuthFormFieldSelect,
		Options: []openconnect.AuthFormChoice{{Value: "staff", Label: "Staff"}, {Value: "guest"}},
	}}}}
	require.EqualError(t, challengeError(group, "alice", "pw"), "authentication failed: dynamic challenge required: GROUP: Staff / guest")
	browser := &openconnect.AuthChallenge{Browser: &openconnect.BrowserRequest{URL: "https://sso.example.com"}}
	require.EqualError(t, challengeError(browser, "", ""), "authentication failed: dynamic challenge required: sign in with a browser")

	// started over after a 403: the user name is filled in, the password is gone
	again := &openconnect.AuthChallenge{Form: &openconnect.AuthForm{Fields: []openconnect.AuthFormField{
		{Name: "username", Kind: openconnect.AuthFormFieldText, Value: "alice"}, {Name: "password", Kind: openconnect.AuthFormFieldPassword},
	}}}
	require.ErrorContains(t, challengeError(again, "alice", "pw"), "authentication failed: the server refused")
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
