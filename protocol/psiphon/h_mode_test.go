package psiphon

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	psiphon "github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/protocol"
	"github.com/sagernet/sing-box/hiddify/edgescan"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

func hModeConfig(t *testing.T, options option.PsiphonOutboundOptions) *psiphon.Config {
	t.Helper()
	options.DataDirectory = t.TempDir()
	config, err := buildConfig(options, time.Minute, "psiphon")
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(config.DataRootDirectory, 0o755))
	require.NoError(t, config.Commit(false), "the core takes the config")
	return config
}

// protocol_mode (Aether's --psiphon-mode): cdn tries fronted meek alone, direct no fronting at all,
// as the first hop and behind a proxy (2170ce9: its direct mode still offered fronting without an
// upstream), both with tactics off, which the core applies over its config and could bring the
// other protocols back. auto is the old behaviour.
func TestH_PsiphonMode(t *testing.T) {
	t.Parallel()
	behind := func(mode string) option.PsiphonOutboundOptions {
		options := hModeOptions(mode)
		options.Detour = "select"
		return options
	}

	for _, mode := range []string{"", "auto", "AUTO"} {
		first := hModeConfig(t, hModeOptions(mode))
		require.Equal(t, firstHopProtocols, first.LimitTunnelProtocols, mode)
		require.False(t, first.DisableTactics, mode)
		chained := hModeConfig(t, behind(mode))
		require.Equal(t, chainedProtocols, chained.LimitTunnelProtocols, mode)
		require.False(t, chained.FrontedMeekCDNScanUseBuiltInSpec, mode)
	}

	cdn := hModeConfig(t, hModeOptions("cdn"))
	hFrontedOnly(t, cdn.LimitTunnelProtocols)
	require.True(t, cdn.DisableTactics)
	require.True(t, cdn.FrontedMeekCDNScanUseBuiltInSpec)

	// behind a proxy the scanner does not run: the core's own CDN scan is on, with the sets
	// named, or the core would drop every CDN protocol
	cdnBehind := behind("cdn")
	cdnBehind.Scanner = &option.PsiphonScannerOptions{Sets: []string{"fastly"}}
	cdnChained := hModeConfig(t, cdnBehind)
	hFrontedOnly(t, cdnChained.LimitTunnelProtocols)
	require.True(t, cdnChained.DisableTactics)
	require.True(t, cdnChained.FrontedMeekCDNScanUseBuiltInSpec)
	require.Equal(t, []string{"fastly"}, cdnChained.FrontedMeekCDNScanBuiltInSets)
	require.True(t, cdnChained.FrontedMeekCDNEnabled())

	for _, options := range []option.PsiphonOutboundOptions{hModeOptions("direct"), behind("Direct")} {
		direct := hModeConfig(t, options)
		require.NotEmpty(t, direct.LimitTunnelProtocols)
		for _, name := range direct.LimitTunnelProtocols {
			require.False(t, protocol.TunnelProtocolUsesFrontedMeek(name), name)
		}
		require.True(t, direct.DisableTactics)
		require.False(t, direct.FrontedMeekCDNScanUseBuiltInSpec)
		require.False(t, direct.FrontedMeekCDNEnabled())
	}

	_, err := buildConfig(hModeDir(t, hModeOptions("fronted")), time.Minute, "psiphon")
	require.ErrorContains(t, err, "unknown protocol_mode")
}

// A config's own protocols are narrowed too; a mode that leaves none fails at load.
func TestH_PsiphonModeFiltersConfigProtocols(t *testing.T) {
	t.Parallel()
	own := base64.StdEncoding.EncodeToString([]byte(`{"LimitTunnelProtocols":["OSSH","FRONTED-MEEK-OSSH","FRONTED-MEEK-CDN-OSSH"]}`))
	direct := hModeConfig(t, hModeConfigOf(own, "direct"))
	require.Equal(t, []string{"OSSH"}, direct.LimitTunnelProtocols)
	cdn := hModeConfig(t, hModeConfigOf(own, "cdn"))
	require.Equal(t, []string{"FRONTED-MEEK-OSSH", "FRONTED-MEEK-CDN-OSSH"}, cdn.LimitTunnelProtocols)

	fronted := base64.StdEncoding.EncodeToString([]byte(`{"LimitTunnelProtocols":["FRONTED-MEEK-OSSH"]}`))
	_, err := buildConfig(hModeDir(t, hModeConfigOf(fronted, "direct")), time.Minute, "psiphon")
	require.ErrorContains(t, err, "leaves none")
}

// In direct mode the scanner names the network and rates the protocols, but probes no edge, and
// neither the scan nor the last way turns the core's CDN scan on.
func TestH_PsiphonDirectModeScansNoEdges(t *testing.T) {
	h, s := hScanOutbound(t)
	h.options.ProtocolMode = protocolModeDirect
	h.scanner.noEdges = !h.edgesWanted()
	require.True(t, s.noEdges)
	config := h.psiphon.config
	config.FrontedMeekCDNScanUseBuiltInSpec = true
	h.useScan(edgescan.NetworkInfo{Name: "wifi/IR"}, nil, nil)
	require.False(t, config.FrontedMeekCDNScanUseBuiltInSpec)
	require.Empty(t, config.FrontedMeekDialOverrides)

	h.options.ProtocolMode = ""
	h.useScan(edgescan.NetworkInfo{Name: "wifi/IR"}, nil, nil)
	require.True(t, config.FrontedMeekCDNScanUseBuiltInSpec, "auto: the core scans when the scanner found nothing")
}

// The region is upper-cased; anything but a two-letter code, which matches no server and never
// connects, fails at load, from the option and from a config.
func TestH_PsiphonEgressRegion(t *testing.T) {
	t.Parallel()
	for given, want := range map[string]string{"": "", "de": "DE", " us ": "US", "GB": "GB"} {
		region, err := egressRegion(given)
		require.NoError(t, err, given)
		require.Equal(t, want, region, given)
	}
	for _, given := range []string{"auto", "Germany", "D1", "D", "ÄÖ"} {
		_, err := egressRegion(given)
		require.ErrorContains(t, err, "two-letter", given)
	}
	config := hModeConfig(t, option.PsiphonOutboundOptions{EgressRegion: "nl"})
	require.Equal(t, "NL", config.EgressRegion)
	fromConfig := hModeConfig(t, option.PsiphonOutboundOptions{Config: base64.StdEncoding.EncodeToString([]byte(`{"EgressRegion":"fr"}`))})
	require.Equal(t, "FR", fromConfig.EgressRegion)
	_, err := buildConfig(option.PsiphonOutboundOptions{EgressRegion: "auto", DataDirectory: t.TempDir()}, time.Minute, "psiphon")
	require.Error(t, err)
}

// The core's AvailableEgressRegions notice without the region asked for is a warning.
func TestH_PsiphonRegionsOffered(t *testing.T) {
	t.Parallel()
	require.Empty(t, regionWarning("DE", nil), "no server known yet")
	require.Empty(t, regionWarning("DE", []string{"US", "DE"}))
	warning := regionWarning("JP", []string{"US", "DE"})
	require.Contains(t, warning, "JP")
	require.Contains(t, warning, "US DE")
	require.Equal(t, []string{"US", "DE"}, noticeStrings(map[string]interface{}{"regions": []interface{}{"US", "DE"}}, "regions"))
	require.Empty(t, noticeStrings(map[string]interface{}{}, "regions"))
}

// An attempt that ends without a tunnel says the first two and the last warning or error.
func TestH_PsiphonNoticeTrail(t *testing.T) {
	t.Parallel()
	var trail noticeTrail
	require.Empty(t, trail.detail())
	notice := func(kind, message string) NoticeEvent {
		return NoticeEvent{Type: kind, Data: map[string]interface{}{"message": message}}
	}
	trail.note(notice("Info", "not kept"))
	trail.note(notice("Warning", "first"))
	trail.note(notice("Error", "second"))
	trail.note(notice("Warning", "third"))
	trail.note(notice("Warning", strings.Repeat("x", 300)))
	require.Equal(t, ": first | second | "+strings.Repeat("x", trailWidth), trail.detail())
	trail.reset()
	require.Empty(t, trail.detail())
}

// The log line is read from the final config: a config that turns tactics back on is told so.
func TestH_PsiphonDescribeConfig(t *testing.T) {
	t.Parallel()
	behind := option.PsiphonOutboundOptions{}
	behind.Detour = "select"
	described := describeConfig(hModeConfig(t, behind))
	require.Contains(t, described, "tactics off")
	require.Contains(t, described, "CDN scan off")
	require.Contains(t, described, "any region")
	require.Contains(t, described, "protocols SSH,")

	scan := option.PsiphonOutboundOptions{EgressRegion: "de", Scanner: &option.PsiphonScannerOptions{Sets: []string{"fastly"}}}
	described = describeConfig(hModeConfig(t, scan))
	require.Contains(t, described, "tactics on")
	require.Contains(t, described, "CDN scan on (fastly)")
	require.Contains(t, described, "region DE")
	require.Contains(t, describeConfig(&psiphon.Config{}), "every protocol")
}

// server_entries_file must name a file, and makes the outbound a ModPsiphon with files of its own.
func TestH_PsiphonServerEntriesFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	_, err := buildConfig(option.PsiphonOutboundOptions{ServerEntriesFile: filepath.Join(dir, "missing"), DataDirectory: dir}, time.Minute, "psiphon")
	require.ErrorContains(t, err, "server_entries_file")
	_, err = buildConfig(option.PsiphonOutboundOptions{ServerEntriesFile: dir, DataDirectory: dir}, time.Minute, "psiphon")
	require.ErrorContains(t, err, "directory")

	entries := filepath.Join(dir, "entries")
	require.NoError(t, os.WriteFile(entries, nil, 0o600))
	plain, err := buildConfig(option.PsiphonOutboundOptions{DataDirectory: dir}, time.Minute, "psiphon")
	require.NoError(t, err)
	require.False(t, isModPsiphon(plain, ""))
	withEntries, err := buildConfig(option.PsiphonOutboundOptions{ServerEntriesFile: entries, DataDirectory: dir}, time.Minute, "psiphon")
	require.NoError(t, err)
	require.True(t, isModPsiphon(withEntries, entries))
	require.Equal(t, filepath.Join(modDataDirectory(dir, withEntries, entries), "psiphon"), withEntries.DataRootDirectory)
	require.NotEqual(t, plain.DataRootDirectory, withEntries.DataRootDirectory)

	out := newTestOutbound(t, option.PsiphonOutboundOptions{ServerEntriesFile: entries, DataDirectory: dir})
	defer out.Close()
	require.Equal(t, entries, out.psiphon.serverEntriesFile)
	require.Equal(t, displayModPsiphon, out.DisplayType())
}

// The file's entries are imported when the data store opens: one that cannot be read as server
// entries fails the start with the reason, and an empty one does not.
func TestH_PsiphonServerEntriesImported(t *testing.T) {
	dir := t.TempDir()
	entries := filepath.Join(dir, "entries")
	require.NoError(t, os.WriteFile(entries, []byte("not hex\n"), 0o600))
	out := newTestOutbound(t, option.PsiphonOutboundOptions{ServerEntriesFile: entries, DataDirectory: dir})
	err := out.psiphon.PreStart()
	require.ErrorContains(t, err, "import psiphon server entries")
	require.False(t, out.psiphon.dataStoreOpened)

	require.NoError(t, os.WriteFile(entries, nil, 0o600))
	require.NoError(t, out.psiphon.PreStart())
	require.NoError(t, out.Close())
}

func hModeOptions(mode string) option.PsiphonOutboundOptions {
	return option.PsiphonOutboundOptions{PsiphonModeOptions: option.PsiphonModeOptions{ProtocolMode: mode}}
}

func hModeConfigOf(config, mode string) option.PsiphonOutboundOptions {
	options := hModeOptions(mode)
	options.Config = config
	return options
}

func hModeDir(t *testing.T, options option.PsiphonOutboundOptions) option.PsiphonOutboundOptions {
	options.DataDirectory = t.TempDir()
	return options
}

func hFrontedOnly(t *testing.T, protocols []string) {
	t.Helper()
	require.NotEmpty(t, protocols)
	for _, name := range protocols {
		require.True(t, protocol.TunnelProtocolUsesFrontedMeek(name), name)
	}
}
