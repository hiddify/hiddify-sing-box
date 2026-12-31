package option

import (
	"net/netip"
	"reflect"

	"github.com/sagernet/sing/common/json/badoption"
)

//H — WARP-flavored MASQUE outbound, tunnels through Cloudflare's consumer WARP service

type MASQUEOutboundTLSOptions struct { //H
	Insecure bool `json:"insecure,omitempty"`
	// CertificatePublicKeySHA256 verifies the endpoint by the SHA-256 (hex) of its certificate's
	// public key instead of the profile's key, as Xray's pinnedPeerPublicKeySha256 does. //H
	CertificatePublicKeySHA256 badoption.Listable[string]          `json:"certificate_public_key_sha256,omitempty"`
	CipherSuites               badoption.Listable[string]          `json:"cipher_suites,omitempty"`
	CurvePreferences           badoption.Listable[CurvePreference] `json:"curve_preferences,omitempty"`
	Fragment                   bool                                `json:"fragment,omitempty"`
	FragmentFallbackDelay      badoption.Duration                  `json:"fragment_fallback_delay,omitempty"`
	RecordFragment             bool                                `json:"record_fragment,omitempty"`
	KernelTx                   bool                                `json:"kernel_tx,omitempty"`
	KernelRx                   bool                                `json:"kernel_rx,omitempty"`
	// ECH hides the tunnel's server name in its ClientHello. Cloudflare's WARP endpoint publishes
	// no ECH config of its own and rejects the public one, so a rejected config falls back to a
	// plain handshake; the pinned peer key still verifies the endpoint. //H
	ECH *OutboundECHOptions `json:"ech,omitempty"`
	// DisableSNI sends no server name for server_name (server_names entries still send theirs).
	// It cannot be combined with fragment or record_fragment, which split the ClientHello at the
	// server name. //H
	DisableSNI bool `json:"disable_sni,omitempty"`
	// UTLS sends the ClientHello of a browser on the HTTP/2 connections; HTTP/3 has no such choice. Fingerprint is
	// Xray's name for its fingerprint, see TLSFingerprint. //H
	UTLS        *OutboundUTLSOptions `json:"utls,omitempty"`
	Fingerprint string               `json:"fingerprint,omitempty"`
}

type MASQUEOutboundOptions struct { //H
	DialerOptions
	Profile                  CloudflareProfile        `json:"profile,omitempty"`
	Device                   *MASQUEDeviceOptions     `json:"device,omitempty"` // an enrolled device, used instead of profile
	MASQUEOutboundTLSOptions MASQUEOutboundTLSOptions `json:"tls,omitempty"`
	UseHTTP2                 bool                     `json:"use_http2,omitempty"`
	UseIPv6                  bool                     `json:"use_ipv6,omitempty"`
	UDPTimeout               badoption.Duration       `json:"udp_timeout,omitempty"`
	UDPKeepalivePeriod       badoption.Duration       `json:"udp_keepalive_period,omitempty"`
	UDPInitialPacketSize     uint16                   `json:"udp_initial_packet_size,omitempty"`
	// MTU of the tunnel, 1280 (the IPv6 minimum, and the default) to 9000. Over HTTP/3, a packet
	// larger than the path carries gets an ICMP "packet too big" back, so TCP adjusts.
	MTU uint32 `json:"mtu,omitempty"`
	// UniqueIdentifier names the saved profile and scanner scores; the tag when empty, as for warp.
	UniqueIdentifier string              `json:"unique_identifier,omitempty"`
	ReconnectDelay   badoption.Duration  `json:"reconnect_delay,omitempty"`
	Scanner          *WARPScannerOptions `json:"scanner,omitempty"`
	// VHTTP is the HTTP version: "h3", "h2" or "auto" (HTTP/3, falling back to HTTP/2); empty
	// is "auto", or "h2" with use_http2.
	VHTTP string `json:"vhttp,omitempty"`
	// ServerName is the TLS server name; consumer-masque.cloudflareclient.com when empty.
	ServerName string `json:"server_name,omitempty"`
	MASQUEConnectOptions
}

// WARPMASQUEOptions makes a warp endpoint use MASQUE instead of WireGuard: the endpoint
// registers the device and looks up the endpoint, then runs a MASQUE tunnel to it. Any setting
// turns it on; enabled does with every default, since an empty object is dropped. //H
type WARPMASQUEOptions struct {
	Enabled              bool                     `json:"enabled,omitempty"`
	TLS                  MASQUEOutboundTLSOptions `json:"tls,omitempty"`
	UseIPv6              bool                     `json:"use_ipv6,omitempty"`
	UDPKeepalivePeriod   badoption.Duration       `json:"udp_keepalive_period,omitempty"`
	UDPInitialPacketSize uint16                   `json:"udp_initial_packet_size,omitempty"`
	ReconnectDelay       badoption.Duration       `json:"reconnect_delay,omitempty"`
	// VHTTP is "h3", "h2" or "auto" (the default).
	VHTTP string `json:"vhttp,omitempty"`
	// ServerName is the TLS server name; consumer-masque.cloudflareclient.com when empty.
	ServerName string `json:"server_name,omitempty"`
	MASQUEConnectOptions
	// Device is a device enrolled elsewhere (a masque:// link's), used before the saved devices
	// and registering. When Cloudflare refuses it, the endpoint takes a saved device or
	// registers one, and does not try this one again.
	Device *MASQUEDeviceOptions `json:"device,omitempty"`
}

// IsEnabled reports whether the warp endpoint uses MASQUE. //H
func (o *WARPMASQUEOptions) IsEnabled() bool {
	return o != nil && (o.Enabled || !reflect.ValueOf(*o).IsZero())
}

// MASQUEConnectOptions are the settings of how the tunnel connects that the masque outbound and
// the warp endpoint's masque block share. Every one of them off or empty keeps the old
// behaviour, except refused_retries, whose default retries a server without MASQUE, and
// stall_timeout, whose default for WARP leaves a connection that went silent. The
// handshake_detour and handoff_* settings are the handoff (Aether's --handshake-via). //H
type MASQUEConnectOptions struct {
	// RefusedRetries is how many times a connect is made again at once, on a new connection,
	// when the server that answered has no MASQUE (a 400 to CONNECT-IP, or another key than the
	// edge's): 0 is 3, negative turns it off.
	RefusedRetries int `json:"refused_retries,omitempty"`
	// ServerNames are more TLS server names to try after server_name, searched and rated as the
	// MASQUE noise presets are. "*.example.com" (here or in server_name) gets a new random label
	// for each connect and probe.
	ServerNames badoption.Listable[string] `json:"server_names,omitempty"`
	// ServerNameLabels are the label prefixes of a "*.domain" server name, which is sent as
	// <label>-<4 hex digits>.domain; cdn, edge, api, static, img, assets when empty.
	ServerNameLabels badoption.Listable[string] `json:"server_name_labels,omitempty"`
	// Opener is sent before the QUIC Initial of each HTTP/3 connection: "stun" (two STUN binding
	// requests, as ICE connectivity checks), "quic-v2" (a QUIC version 2 packet, answered with a
	// version negotiation), "auto" (both) or "off"/"" (nothing, the default).
	Opener string `json:"opener,omitempty"`
	// OpenerWait is how long the connect waits for an answer to the QUIC v2 packet; 600ms when 0.
	OpenerWait badoption.Duration `json:"opener_wait,omitempty"`
	// OpenerRefresh sends the opener again before a packet that follows this long without one
	// sent; 15s when 0, never when negative.
	OpenerRefresh badoption.Duration `json:"opener_refresh,omitempty"`
	// DataCheck checks, after CONNECT-IP succeeds, that packets flow through the tunnel.
	DataCheck *MASQUEDataCheckOptions `json:"data_check,omitempty"`
	// StallTimeout drops a connection that carries packets out and none in for this long, though
	// DNS queries were sent through it too, and moves to another endpoint. When 0 it is 6s for
	// the warp endpoint, and off for the masque outbound: a server of the user's own may not reach the
	// resolvers. Never when negative.
	StallTimeout badoption.Duration `json:"stall_timeout,omitempty"`
	// DisableConnectionID connects over HTTP/3 without a QUIC connection ID of this side, as before
	// it was added. Cloudflare ends some connections without one with PROTOCOL_VIOLATION. A handoff
	// needs one, so it then has quic-go's short one.
	DisableConnectionID bool `json:"disable_connection_id,omitempty"`
	// HandshakeDetour is the tag of an outbound that carries UDP: each HTTP/3 connection makes its
	// QUIC handshake and CONNECT-IP through it, then moves to a socket of the tunnel's own dialer
	// as the same connection, so Cloudflare places the session (and its exit) where the detour
	// is while the traffic goes direct. Empty is off. Not with vhttp h2; with auto, only the
	// HTTP/3 leg moves.
	HandshakeDetour string `json:"handshake_detour,omitempty"`
	// HandshakeDetourTimeout is the most the QUIC handshake and CONNECT-IP through the detour
	// take; 10s when 0.
	HandshakeDetourTimeout badoption.Duration `json:"handshake_detour_timeout,omitempty"`
	// HandoffTimeout is the most the move to the tunnel's dialer takes, from the first new socket
	// to an answer through it; 10s when 0.
	HandoffTimeout badoption.Duration `json:"handoff_timeout,omitempty"`
	// HandoffTry is how long a new socket has to answer before another one is tried; 1.6s when 0.
	HandoffTry badoption.Duration `json:"handoff_try,omitempty"`
	// HandoffSettle is the most the move waits first for a DNS answer through the detour; 1.2s
	// when 0, no wait when negative.
	HandoffSettle badoption.Duration `json:"handoff_settle,omitempty"`
}

// MASQUEDataCheckOptions: a DNS query sent through the tunnel's IP packets to public resolvers,
// after CONNECT-IP succeeds, and then a download; a connection that does not carry them fails, so
// auto moves to HTTP/2. //H
type MASQUEDataCheckOptions struct {
	Enabled bool `json:"enabled,omitempty"`
	// Timeout is how long the check waits for its answers; 10s when 0.
	Timeout badoption.Duration `json:"timeout,omitempty"`
	// Answers is how many answers pass the check; 2 when 0.
	Answers int `json:"answers,omitempty"`
	// Resend is the time after which a query without an answer is sent again, to the next
	// resolver; 700ms when 0.
	Resend badoption.Duration `json:"resend,omitempty"`
	// Resolvers are asked in turn, those of the tunnel address's family; when empty, 9.9.9.9,
	// 208.67.222.222, 94.140.14.14, 8.8.8.8 and their IPv6 ones.
	Resolvers badoption.Listable[netip.Addr] `json:"resolvers,omitempty"`
	// Packets is how many small packets go out over HTTP/3 after the answers, before one more answer
	// has to come: some filters cut a flow after its first hundred packets; 200 when 0, none when
	// negative.
	Packets int `json:"packets,omitempty"`
	// Flows is how many connections are made at once when one was cut off within Packets, to find
	// one that is not; 6 when 0, one after the other when 1 or negative.
	Flows int `json:"flows,omitempty"`
	// Download is how many bytes are downloaded through the tunnel after the answers, since small
	// packets pass on a connection that is about to stall; 102400 when 0, none when negative.
	Download int `json:"download,omitempty"`
	// DownloadURLs are tried in turn, "{bytes}" in them being the size; Cloudflare's speed test
	// when empty.
	DownloadURLs badoption.Listable[string] `json:"download_urls,omitempty"`
	// DownloadIdle is how long the download may bring nothing before the check fails; 5s when 0.
	DownloadIdle badoption.Duration `json:"download_idle,omitempty"`
}
