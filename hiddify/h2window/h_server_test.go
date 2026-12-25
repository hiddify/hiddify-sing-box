package h2window

import (
	"net/http"
	"testing"
)

func TestH_ServerConfig(t *testing.T) {
	defer func(enabled bool) { Enabled = enabled }(Enabled)
	Enabled = false
	if config := ServerConfig(nil); config.MaxReceiveBufferPerConnection != serverConnectionWindow || config.MaxReceiveBufferPerStream != serverStreamWindow {
		t.Fatal(config)
	}
	own := &http.HTTP2Config{MaxReceiveBufferPerConnection: 1 << 20, MaxConcurrentStreams: 7}
	if config := ServerConfig(own); config.MaxReceiveBufferPerConnection != 1<<20 || config.MaxReceiveBufferPerStream != 1<<20 || config.MaxConcurrentStreams != 7 {
		t.Fatal(config)
	}
	if own.MaxReceiveBufferPerStream != 0 {
		t.Fatal("the config was changed")
	}
	Enabled = true
	if ServerConfig(nil) != nil || ServerConfig(own) != own {
		t.Fatal("a small device got large windows")
	}
}
