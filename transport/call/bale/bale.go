// Package bale carries proxy traffic inside Bale (web.bale.ai) Meet calls.
//
// Bale uses gRPC-Web / Protobuf (https://next-ws.bale.ai) for phone authentication
// (bale.auth.v1.Auth) and call signaling (bale.meet.v1.Meet), and LiveKit WebRTC
// (transport/call/livekit) for media/data transport.
package bale

import (
	"fmt"
	"strings"

	"github.com/sagernet/sing-box/transport/call/livekit"
)

const (
	// GRPCBase is the primary Bale gRPC-Web endpoint.
	GRPCBase = "https://next-ws.bale.ai"
	// FallbackGRPCBase is the secondary Bale gRPC-Web endpoint.
	FallbackGRPCBase = "https://maviz-ws.bale.ai"
	// Origin is the Bale web client origin.
	Origin = "https://web.bale.ai"
	// MeetLinkBase is the Bale meet link prefix.
	MeetLinkBase = "https://meet.bale.ai/i/"

	// WebAppID and WebAPIKey match the Bale web client (web.bale.ai).
	WebAppID   = 4
	WebAPIKey  = "C28D46DC4C3A7A26564BFCC48B929086A95C93C98E789A19847BEE8627DE4E7D"
	AppVersion = "189009"

	TunnelModeDC    = livekit.TunnelModeDC
	TunnelModeVideo = livekit.TunnelModeVideo
)

// CookieAllowlist names the cookies carried for an authenticated Bale session.
var CookieAllowlist = []string{"bale_session", "token_bale", "token", "access_token", "session"}

// ParseMeetSession extracts the call session code from a Bale meet link
// (https://meet.ble.ai/i/<code>, https://meet.bale.ai/i/<code>, bale://<code>,
// or a bare session code).
func ParseMeetSession(joinLink string) string {
	s := strings.TrimSpace(joinLink)
	if s == "" {
		return ""
	}
	if i := strings.IndexByte(s, '?'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, '#'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimRight(s, "/")
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		s = s[i+1:]
	}
	return s
}

// MeetLink formats the canonical join link for a Bale call session code.
func MeetLink(session string) string {
	s := strings.TrimSpace(session)
	if strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://") {
		return s
	}
	return MeetLinkBase + s
}

// NormalizePhone normalizes an Iranian/international phone number to digits
// without leading '+' (int64 phoneNumber format in bale.auth.v1.Auth).
func NormalizePhone(phone string) (int64, string, error) {
	var b strings.Builder
	for _, r := range strings.TrimSpace(phone) {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	digits := b.String()
	if strings.HasPrefix(digits, "00") {
		digits = digits[2:]
	}
	if strings.HasPrefix(digits, "0") && len(digits) == 11 {
		digits = "98" + digits[1:]
	}
	if len(digits) < 7 {
		return 0, "", fmt.Errorf("bale: invalid phone number %q", phone)
	}
	var n int64
	for _, r := range digits {
		n = n*10 + int64(r-'0')
	}
	return n, digits, nil
}
