package option

import "github.com/sagernet/sing/common/json/badoption"

// JuicityInboundOptions is a Juicity server (https://github.com/juicity/juicity): a QUIC proxy
// with TUIC's authentication and UDP carried in streams. TLS is required and its ALPN is `h3`
// unless set.
type JuicityInboundOptions struct {
	ListenOptions
	// Users are the accounts that may connect.
	Users []JuicityUser `json:"users,omitempty"`
	// CongestionControl is the sender's algorithm: bbr (default), cubic or new_reno.
	CongestionControl string `json:"congestion_control,omitempty" enum:"bbr,cubic,new_reno"`
	// AuthTimeout is how long a new connection may stay without a valid authentication.
	// Default 10s, as the reference server.
	AuthTimeout badoption.Duration `json:"auth_timeout,omitempty"`
	InboundTLSOptionsContainer
	QUICOptions
}

type JuicityUser struct {
	// Name is the user name in logs and in rules (auth_user).
	Name string `json:"name,omitempty"`
	// UUID identifies the user.
	UUID string `json:"uuid,omitempty"`
	// Password is the user's secret. It is never sent: both sides derive a token from it.
	Password string `json:"password,omitempty"`
}

// JuicityOutboundOptions is a Juicity client. Its fields match a `juicity://` share link and the
// reference client's config. TLS is always on, with ALPN `h3` unless set.
type JuicityOutboundOptions struct {
	DialerOptions
	ServerOptions
	// UUID and Password are the account on the server.
	UUID     string `json:"uuid,omitempty"`
	Password string `json:"password,omitempty"`
	// CongestionControl is the sender's algorithm: bbr (default), cubic or new_reno. It does not
	// have to match the server's.
	CongestionControl string `json:"congestion_control,omitempty" enum:"bbr,cubic,new_reno"`
	// PinnedCertchainSHA256 is the hash of the server's certificate chain, as
	// `juicity-server generate-certchain-hash` prints it (base64, URL-safe base64 or hex). With
	// it the server is checked by this hash only, so a self-signed certificate is accepted
	// without tls.insecure.
	PinnedCertchainSHA256 string `json:"pinned_certchain_sha256,omitempty"`
	// Network limits the outbound to tcp or udp. Both by default.
	Network NetworkList `json:"network,omitempty"`
	// Underlay sends UDP as encrypted datagrams from a socket of its own, beside the QUIC
	// connection, instead of in a QUIC stream: no head-of-line blocking or QUIC congestion control
	// for games and calls, but the datagrams do not look like QUIC. Every server accepts them.
	Underlay bool `json:"underlay,omitempty"`
	OutboundTLSOptionsContainer
	QUICOptions
}
