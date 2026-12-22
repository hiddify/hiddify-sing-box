package option

import "github.com/sagernet/sing/common/json/badoption"

type NTPOptions struct {
	Enabled       bool               `json:"enabled,omitempty"`
	Interval      badoption.Duration `json:"interval,omitempty"`
	WriteToSystem bool               `json:"write_to_system,omitempty"`
	// Background starts without waiting for the server, and uses the last run's correction, from the
	// cache file, until it answers.
	Background bool `json:"background,omitempty"` //H
	// FallbackServers (host or host:port) are asked in turn when Server does not answer; with Background.
	FallbackServers []string `json:"fallback_servers,omitempty"` //H
	ServerOptions
	DialerOptions
}
