package box_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"

	"github.com/stretchr/testify/require"
)

// The start reports the default interface it begins with. That is no change: it had every outbound
// tested a second time, two seconds into the first round.
func TestH_StartIsNoNetworkChange(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	logFile := filepath.Join(t.TempDir(), "box.log")
	ctx := include.Context(context.Background())
	instance, err := box.New(box.Options{Context: ctx, Options: hParseOptions(t, ctx, `{
	"log": {"level": "info", "output": "`+logFile+`"},
	"outbounds": [
		{"type": "selector", "tag": "select", "outbounds": ["a", "b"], "default": "a"},
		{"type": "direct", "tag": "a"},
		{"type": "direct", "tag": "b"}
	],
	"route": {"final": "select", "auto_detect_interface": true},
	"experimental": {"monitoring": {"urls": ["`+server.URL+`"], "ipinfo_url": "`+server.URL+`/ip", "interval": "10m"}}
}`)})
	require.NoError(t, err)
	t.Cleanup(func() { instance.Close() })
	require.NoError(t, instance.Start())
	readLog := func() string {
		content, readErr := os.ReadFile(logFile)
		require.NoError(t, readErr)
		return string(content)
	}
	waited := time.Now()
	for time.Since(waited) < 5*time.Second {
		time.Sleep(100 * time.Millisecond)
		require.NotContains(t, readLog(), "network changed")
	}
	if !strings.Contains(readLog(), "updated default interface") {
		t.Skip("no default interface here")
	}
	require.Contains(t, readLog(), "MONITORING cycle 1 ends")
}
