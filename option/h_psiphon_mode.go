package option

// H: PsiphonModeOptions choose how a Psiphon outbound reaches the Psiphon network.
type PsiphonModeOptions struct {
	// ProtocolMode limits the tunnel protocols: "auto" (or empty) tries them all, "direct" only
	// those that dial a Psiphon server directly, "cdn" only those fronted through a CDN, and
	// "inproxy" only those relayed by an in-proxy (Conduit) peer over WebRTC. "inproxy" needs
	// Psiphon as the first hop (no detour, or a direct one).
	ProtocolMode string `json:"protocol_mode,omitempty"`
	// InproxyPersonalCompartmentID pairs the outbound with a personal Conduit: it then uses only
	// the in-proxy peers sharing that compartment ID. It implies protocol_mode "inproxy".
	InproxyPersonalCompartmentID string `json:"inproxy_personal_compartment_id,omitempty"`
	// ObfuscatedServerListRootURL is where the obfuscated server lists (OSL) are fetched from;
	// the config's, or Psiphon's own, when empty.
	ObfuscatedServerListRootURL string `json:"obfuscated_server_list_root_url,omitempty"`
}
