package box_test

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

// WARP over HTTP/3 whose handshake goes through Psiphon (Aether's --handshake-via DE) connects and stays up, on
// the two ports Psiphon's servers carry, and runs on this line. HIDDIFY_PSIPHON_REGION is the region
// (DE): it has to reach the Cloudflare data center this line reaches.
func TestH_PsiphonLiveMASQUEHandshake(t *testing.T) {
	if os.Getenv("HIDDIFY_PSIPHON_E2E") == "" || os.Getenv("HIDDIFY_WARP_E2E") == "" {
		t.Skip("HIDDIFY_PSIPHON_E2E and HIDDIFY_WARP_E2E are not both set")
	}
	region := os.Getenv("HIDDIFY_PSIPHON_REGION")
	if region == "" {
		region = "DE"
	}
	level := os.Getenv("HIDDIFY_LOG")
	if level == "" {
		level = "warn"
	}
	directory := t.TempDir()
	for _, port := range []int{443, 8443} {
		t.Run(strconv.Itoa(port), func(t *testing.T) {
			mixedPort := hFreeTCPPort(t)
			ctx := include.Context(context.Background())
			options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(`{
				"log": {"level": "`+level+`"},
				"experimental": {"cache_file": {"enabled": true, "path": "`+filepath.Join(directory, "cache.db")+`", "store_warp_config": true, "store_masque_config": true}},
				"inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(mixedPort)+`}],
				"endpoints": [{"type": "warp", "tag": "warp", "mode": "masque", "server_port": `+strconv.Itoa(port)+`, "unique_identifier": "live-handoff", "masque": {"vhttp": "h3", "handshake_detour": "psiphon"}}],
				"outbounds": [
					{"type": "psiphon", "tag": "psiphon", "egress_region": "`+region+`", "data_directory": "`+filepath.Join(directory, "psiphon")+`"},
					{"type": "direct", "tag": "direct"}
				],
				"route": {"final": "warp"}
			}`))
			require.NoError(t, err)
			instance, err := box.New(box.Options{Context: ctx, Options: options})
			require.NoError(t, err)
			defer instance.Close()
			require.NoError(t, instance.Start())
			proxy, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(mixedPort))
			require.Eventually(t, func() bool {
				client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}, Timeout: 15 * time.Second}
				response, err := client.Get("https://www.cloudflare.com/cdn-cgi/trace")
				if err != nil {
					return false
				}
				defer response.Body.Close()
				body, _ := io.ReadAll(response.Body)
				t.Log(string(body))
				return strings.Contains(string(body), "warp=on") || strings.Contains(string(body), "warp=plus")
			}, time.Minute, 2*time.Second, "no WARP traffic after a handshake through Psiphon")
		})
	}
}
