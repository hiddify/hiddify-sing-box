package h2window

import "net/http"

// What a client may send to a server of ours before it is read, unless the config says something else. Go's
// server takes 1 MB for the whole connection, so an upload got one megabyte in a round trip: at most 140 Mbit/s
// at 60 ms, for all streams together, however fast the line was.
const (
	serverConnectionWindow = 16 << 20
	serverStreamWindow     = 4 << 20
)

// ServerConfig is config with these windows where it sets none. A small device (a router) keeps Go's.
func ServerConfig(config *http.HTTP2Config) *http.HTTP2Config {
	if Enabled {
		return config
	}
	var with http.HTTP2Config
	if config != nil {
		with = *config
	}
	if with.MaxReceiveBufferPerConnection == 0 {
		with.MaxReceiveBufferPerConnection = serverConnectionWindow
	}
	if with.MaxReceiveBufferPerStream == 0 {
		with.MaxReceiveBufferPerStream = min(serverStreamWindow, with.MaxReceiveBufferPerConnection)
	}
	return &with
}
