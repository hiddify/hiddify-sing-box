package option

import "github.com/sagernet/sing/common/json/badoption"

type PsiphonOutboundOptions struct {
	Network NetworkList `json:"network,omitempty"`
	DialerOptions

	Config string `json:"config,omitempty"`

	DataDirectory                           string                 `json:"data_directory,omitempty"`
	EgressRegion                            string                 `json:"egress_region,omitempty"`
	PropagationChannelID                    string                 `json:"propagation_channel_id,omitempty"`
	SponsorID                               string                 `json:"sponsor_id,omitempty"`
	NetworkID                               string                 `json:"network_id,omitempty"`
	ClientPlatform                          string                 `json:"client_platform,omitempty"`
	ClientVersion                           string                 `json:"client_version,omitempty"`
	RemoteServerListURL                     string                 `json:"remote_server_list_url,omitempty"`
	RemoteServerListDownloadFilename        string                 `json:"remote_server_list_download_filename,omitempty"`
	RemoteServerListSignaturePublicKey      string                 `json:"remote_server_list_signature_public_key,omitempty"`
	UpstreamProxyURL                        string                 `json:"upstream_proxy_url,omitempty"`
	AllowDefaultDNSResolverWithBindToDevice *bool                  `json:"allow_default_dns_resolver_with_bind_to_device,omitempty"`
	EstablishTunnelTimeout                  badoption.Duration     `json:"establish_tunnel_timeout,omitempty"`
	Scanner                                 *PsiphonScannerOptions `json:"scanner,omitempty"` //H
	// ServerAffinityGracePeriod is the head start the server of the last tunnel gets before the
	// other servers are tried; the tunnel core's own (1s) when zero. See protocol/psiphon/h_affinity.go.
	ServerAffinityGracePeriod badoption.Duration `json:"server_affinity_grace_period,omitempty"` //H

	PsiphonModeOptions //H: protocol_mode, in-proxy (Conduit), OSL, see h_psiphon_mode.go
	// ServerEntriesFile is a file of Psiphon server entries imported at each start, so the first
	// connection does not wait for the remote server list. Its entries are not signed: the
	// outbound is a ModPsiphon.
	ServerEntriesFile string `json:"server_entries_file,omitempty"` //H
}
