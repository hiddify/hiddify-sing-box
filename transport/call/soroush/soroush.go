// Package soroush carries proxy traffic inside Soroush Plus (web.splus.ir) conference calls.
//
// Soroush Plus uses a custom MTProto 2.0 backend over WebSocket (wss://im-server.splus.ir:443/apiws)
// for authentication and conference signaling (conference.createConferenceCall,
// conference.resolveConferenceCall, conference.joinConferenceCall), and LiveKit WebRTC
// (transport/call/livekit) for media/data transport.
package soroush

import (
	"fmt"
	"strings"

	"github.com/sagernet/sing-box/transport/call/livekit"
)

const (
	// Origin is the Soroush Plus web client origin sent on WebSocket connections.
	Origin = "https://web.splus.ir"
	// MeetBaseURL is the public Soroush Plus conference link prefix.
	MeetBaseURL = "https://splus.ir/meet/"

	// APIID and APIHash match the Soroush Plus web client (web.splus.ir).
	APIID      = 1030400
	APIHash    = "6edb16cf88714a4e9a805e928c39c937"
	AppVersion = "4.0.2 A"
	MTLayer    = 190

	// DefaultDC is the default Soroush Plus datacenter.
	DefaultDC = 2

	TunnelModeDC    = livekit.TunnelModeDC
	TunnelModeVideo = livekit.TunnelModeVideo
)

// CookieAllowlist names cookies that can carry an exported Soroush session string.
var CookieAllowlist = []string{"splus_session", "session"}

// WSEndpointForDC returns the Soroush Plus MTProto WebSocket URL for dcID.
func WSEndpointForDC(dcID int) string {
	if dcID == 6 {
		return "wss://im-server-2.splus.ir:443/apiws"
	}
	return "wss://im-server.splus.ir:443/apiws"
}

// ParseMeetSlug extracts the conference slug from a Soroush Plus meet link
// (https://splus.ir/meet/<slug>, https://talkapp.ir/meet/<slug>, soroush://<slug>,
// or a bare slug).
func ParseMeetSlug(joinLink string) string {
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

// MeetLink formats the canonical join link for a conference slug.
func MeetLink(slug string) string {
	return MeetBaseURL + strings.TrimSpace(slug)
}

// NormalizePhone normalizes an Iranian/international phone number to digits
// without leading '+' (matching Telegram/Soroush MTProto phone_number format).
func NormalizePhone(phone string) (string, error) {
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
		return "", fmt.Errorf("soroush: invalid phone number %q", phone)
	}
	return digits, nil
}
