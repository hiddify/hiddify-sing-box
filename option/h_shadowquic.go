package option

import "github.com/sagernet/sing/common/json/badoption"

// ShadowQUICOutboundOptions is a ShadowQUIC client (https://github.com/spongebob888/shadowquic):
// a QUIC proxy whose handshake is JLS, a TLS 1.3 handshake that looks like one to server_name
// and authenticates by username and password. A prober that is not a user is forwarded to the
// real server_name, so the server looks like that site. There is no certificate to check.
// Its fields match an `sq://` share link and the reference client's config.
type ShadowQUICOutboundOptions struct {
	DialerOptions
	ServerOptions
	// Username and Password are the JLS user on the server. Both are required.
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// ServerName is the SNI the handshake shows, the site the server falls back to: it must be
	// the server's jls_upstream host. The server's address when empty.
	ServerName string `json:"server_name,omitempty"`
	// ALPN is the TLS ALPN, h3 by default on the server.
	ALPN badoption.Listable[string] `json:"alpn,omitempty"`
	// CongestionControl is the sender's algorithm: bbr (default), cubic or new_reno.
	CongestionControl string `json:"congestion_control,omitempty" enum:"bbr,cubic,new_reno"`
	// UDPOverStream carries UDP in QUIC streams instead of QUIC datagrams.
	UDPOverStream bool `json:"udp_over_stream,omitempty"`
	// ZeroRTTHandshake resumes the session with 0-RTT: one round trip less, but the first
	// packets can be replayed.
	ZeroRTTHandshake bool `json:"zero_rtt_handshake,omitempty"`
	// Network limits the outbound to tcp or udp. Both by default.
	Network NetworkList `json:"network,omitempty"`
}

// ShadowQUICInboundOptions is a ShadowQUIC server. It needs no certificate: a client that proves a
// user's password gets the proxy, and any other is forwarded to jls_upstream, a real site that
// answers over QUIC, so a prober sees that site.
type ShadowQUICInboundOptions struct {
	ListenOptions
	// Users are the JLS users that may connect.
	Users []ShadowQUICUser `json:"users,omitempty"`
	// JLSUpstream is the site the server imitates. Required.
	JLSUpstream ShadowQUICJLSUpstream `json:"jls_upstream"`
	// ALPN is the TLS ALPN, h3 by default.
	ALPN badoption.Listable[string] `json:"alpn,omitempty"`
	// CongestionControl is the sender's algorithm: bbr (default), cubic or new_reno.
	CongestionControl string `json:"congestion_control,omitempty" enum:"bbr,cubic,new_reno"`
	// ZeroRTTHandshake accepts 0-RTT from clients that resume a session.
	ZeroRTTHandshake bool `json:"zero_rtt_handshake,omitempty"`
	// IdleTimeout closes a quiet connection, 30s by default.
	IdleTimeout badoption.Duration `json:"idle_timeout,omitempty"`
}

type ShadowQUICUser struct {
	// Username is the JLS user name, and the user in logs and in rules (auth_user).
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

type ShadowQUICJLSUpstream struct {
	// Address is the site's host:port, where clients that are not users are forwarded.
	Address string `json:"address,omitempty"`
	// ServerName is the SNI clients must show: the host of address unless it is an IP.
	ServerName string `json:"server_name,omitempty"`
	// Detour is the outbound the forwarded clients go through, direct when empty.
	Detour string `json:"detour,omitempty"`
}
