package box_test

import (
	"context"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"weak"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// H: the life of a box around a hot reload: what New checks, what a start that fails leaves
// behind, and what a reload starts, closes and lets go of.

// hQuiet: no log, and a monitoring that tests against nothing, once: the tests need no network.
const hQuiet = `"log": {"disabled": true}, ` + hOfflineMonitoring

const hOfflineMonitoring = `"experimental": {"monitoring": {"urls": ["http://127.0.0.1:1/none"], "interval": "1h", "url_test_timeout": "1s"}}`

func hNewBox(t *testing.T, config string) (*box.Box, context.Context, option.Options, error) {
	t.Helper()
	ctx := include.Context(context.Background())
	options := hParseOptions(t, ctx, config)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err == nil {
		t.Cleanup(func() { instance.Close() })
	}
	return instance, ctx, options, err
}

func hReload(t *testing.T, instance *box.Box, ctx context.Context, config string) box.HotReloadResult {
	t.Helper()
	options := hParseOptions(t, ctx, config)
	result, err := instance.HotReloadWithResult(context.Background(), &options)
	require.NoError(t, err)
	return result
}

// The outbounds and DNS servers are sorted by their dependencies when the box is created, so a
// detour or a resolver that does not exist is an error of New, with the tag in it; and one that
// is there starts before what uses it, wherever it is in the config.
func TestH_NewChecksDependencies(t *testing.T) {
	_, _, _, err := hNewBox(t, `{
		`+hQuiet+`,
		"outbounds": [{"type": "socks", "tag": "a", "server": "127.0.0.1", "server_port": 1, "detour": "missing"}]
	}`)
	require.ErrorContains(t, err, "dependency[missing] not found for outbound[a]")

	_, _, _, err = hNewBox(t, `{
		`+hQuiet+`,
		"outbounds": [
			{"type": "socks", "tag": "lazy", "lazy": true, "server": "127.0.0.1", "server_port": 1, "detour": "missing"},
			{"type": "direct", "tag": "direct"}
		]
	}`)
	require.ErrorContains(t, err, "dependency[missing] not found for outbound[lazy]", "a lazy outbound depends on its detour too")

	_, _, _, err = hNewBox(t, `{
		`+hQuiet+`,
		"outbounds": [
			{"type": "socks", "tag": "a", "server": "127.0.0.1", "server_port": 1, "detour": "b"},
			{"type": "socks", "tag": "b", "server": "127.0.0.1", "server_port": 1, "detour": "a"}
		]
	}`)
	require.ErrorContains(t, err, "circular outbound dependency")

	_, _, _, err = hNewBox(t, `{
		`+hQuiet+`,
		"dns": {"servers": [{"type": "udp", "tag": "a", "server": "dns.example", "domain_resolver": "missing"}]}
	}`)
	require.ErrorContains(t, err, "missing")

	_, _, _, err = hNewBox(t, `{
		`+hQuiet+`,
		"outbounds": [{"type": "direct", "tag": "a"}],
		"route": {"rules": [{"domain": "example.com", "outbound": "missing"}]}
	}`)
	require.ErrorContains(t, err, "outbound not found: missing")

	// in the config after what uses them: still started first
	instance, _, _, err := hNewBox(t, `{
		`+hQuiet+`,
		"dns": {"servers": [
			{"type": "udp", "tag": "named", "server": "dns.example", "domain_resolver": "plain"},
			{"type": "udp", "tag": "plain", "server": "127.0.0.1", "server_port": 5353}
		]},
		"outbounds": [
			{"type": "selector", "tag": "select", "outbounds": ["front", "lazy"]},
			{"type": "socks", "tag": "lazy", "lazy": true, "server": "127.0.0.1", "server_port": 1, "detour": "front"},
			{"type": "socks", "tag": "front", "server": "127.0.0.1", "server_port": 1, "detour": "back"},
			{"type": "direct", "tag": "back"}
		]
	}`)
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	require.Equal(t, "select", instance.Outbound().Default().Tag())
	require.NoError(t, instance.Close())
}

// Without outbounds or DNS servers the box has the direct outbound and the local server it falls
// back on from the moment it is created, and a reload that brings outbounds of its own puts
// them beside it.
func TestH_DefaultFallbacksAndHotReload(t *testing.T) {
	instance, ctx, _, err := hNewBox(t, `{`+hQuiet+`}`)
	require.NoError(t, err)
	require.Equal(t, "direct", instance.Outbound().Default().Tag(), "there before the start")
	dnsTransport := service.FromContext[adapter.DNSTransportManager](ctx)
	require.Equal(t, "local", dnsTransport.Default().Tag())
	require.NoError(t, instance.Start())
	fallback := instance.Outbound().Default()

	result := hReload(t, instance, ctx, `{
		`+hQuiet+`,
		"dns": {"servers": [{"type": "udp", "tag": "udp", "server": "127.0.0.1", "server_port": 5353}], "final": "udp"},
		"outbounds": [
			{"type": "direct", "tag": "a"},
			{"type": "selector", "tag": "select", "outbounds": ["a"]}
		],
		"route": {"final": "select"}
	}`)
	require.Equal(t, []string{"a", "select"}, result.Outbounds.Created)
	require.Equal(t, "select", instance.Outbound().Default().Tag())
	require.Equal(t, "udp", dnsTransport.Default().Tag())
	require.Same(t, fallback, hOutbound(t, instance, "direct"), "the fallback stays")

	// and back to nothing: the fallbacks are the defaults again
	result = hReload(t, instance, ctx, `{`+hQuiet+`}`)
	require.Equal(t, []string{"a", "select"}, result.Outbounds.Removed)
	require.Equal(t, "direct", instance.Outbound().Default().Tag())
	require.Equal(t, "local", dnsTransport.Default().Tag())
	require.NoError(t, instance.Close())
}

// A start that fails closes what it had started: the port of the inbound that did start is free
// again, and a box of the same config minus the broken part starts.
func TestH_StartFailureClosesWhatStarted(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer taken.Close()
	takenPort := taken.Addr().(*net.TCPAddr).Port
	port := hFreeTCPPort(t)
	config := func(second string) string {
		return `{
			` + hQuiet + `,
			"inbounds": [
				{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": ` + strconv.Itoa(port) + `}` + second + `
			],
			"outbounds": [
				{"type": "socks", "tag": "lazy", "lazy": true, "server": "127.0.0.1", "server_port": 1},
				{"type": "direct", "tag": "direct"}
			]
		}`
	}
	instance, _, _, err := hNewBox(t, config(`,
				{"type": "mixed", "tag": "busy", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(takenPort)+`}`))
	require.NoError(t, err)
	require.Error(t, instance.Start())
	listener, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	require.NoError(t, err, "the inbound that started was closed")
	listener.Close()
	require.NoError(t, instance.Close(), "closing again is nothing")

	instance, ctx, options, err := hNewBox(t, config(""))
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	_, err = instance.HotReloadWithResult(context.Background(), &options)
	require.NoError(t, err)
	require.NoError(t, instance.Close())
	changed := hParseOptions(t, ctx, config(""))
	changed.Outbounds = changed.Outbounds[1:]
	_, err = instance.HotReloadWithResult(context.Background(), &changed)
	require.NoError(t, err, "a lazy outbound that goes after the box closed")
}

// A reload creates what is new in the order of the dependencies, also across DNS servers, and
// what a reload removed or replaced is closed and let go of: nothing in the box still holds it.
func TestH_HotReloadReleasesWhatItReplaced(t *testing.T) {
	config := func(outbounds, servers string) string {
		return `{
			` + hQuiet + `,
			"dns": {"servers": [` + servers + `]},
			"outbounds": [` + outbounds + `],
			"route": {"final": "select"}
		}`
	}
	instance, ctx, _, err := hNewBox(t, config(`
		{"type": "selector", "tag": "select", "outbounds": ["a", "front", "lazy"]},
		{"type": "direct", "tag": "a"},
		{"type": "socks", "tag": "front", "server": "127.0.0.1", "server_port": 1, "detour": "back"},
		{"type": "socks", "tag": "lazy", "lazy": true, "server": "127.0.0.1", "server_port": 1, "detour": "back"},
		{"type": "direct", "tag": "back"}`, `
		{"type": "udp", "tag": "named", "server": "dns.example", "domain_resolver": "plain"},
		{"type": "udp", "tag": "plain", "server": "127.0.0.1", "server_port": 5353}`))
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	dnsTransport := service.FromContext[adapter.DNSTransportManager](ctx)

	// the DNS servers: nothing else in a box points at them (what a URL test stored of an outbound
	// keeps that outbound, which adapter/outbound tests on the manager alone)
	gone := map[string]func() bool{
		"named": hCollectedDNSServer(t, dnsTransport, "named"),
		"plain": hCollectedDNSServer(t, dnsTransport, "plain"),
	}
	a := hOutbound(t, instance, "a")

	// back is replaced by back2, which the two that used it follow; the same for the DNS servers
	result := hReload(t, instance, ctx, config(`
		{"type": "selector", "tag": "select", "outbounds": ["a", "front", "lazy"]},
		{"type": "direct", "tag": "a"},
		{"type": "socks", "tag": "front", "server": "127.0.0.1", "server_port": 1, "detour": "back2"},
		{"type": "socks", "tag": "lazy", "lazy": true, "server": "127.0.0.1", "server_port": 1, "detour": "back2"},
		{"type": "direct", "tag": "back2"}`, `
		{"type": "udp", "tag": "named", "server": "dns.example", "domain_resolver": "plain2"},
		{"type": "udp", "tag": "plain2", "server": "127.0.0.1", "server_port": 5354}`))
	require.Equal(t, []string{"back2"}, result.Outbounds.Created)
	require.Equal(t, []string{"front", "lazy", "select"}, result.Outbounds.Replaced)
	require.Equal(t, []string{"back"}, result.Outbounds.Removed)
	require.Equal(t, []string{"plain2"}, result.DNSServers.Created)
	require.Equal(t, []string{"named"}, result.DNSServers.Replaced)
	require.Equal(t, []string{"plain"}, result.DNSServers.Removed)
	require.Same(t, a, hOutbound(t, instance, "a"))
	_, loaded := dnsTransport.Transport("plain")
	require.False(t, loaded)

	deadline := time.Now().Add(10 * time.Second)
	for len(gone) > 0 && time.Now().Before(deadline) {
		runtime.GC()
		maps.DeleteFunc(gone, func(_ string, collected func() bool) bool { return collected() })
		time.Sleep(20 * time.Millisecond)
	}
	require.Empty(t, slices.Collect(maps.Keys(gone)), "the box still holds DNS servers the reload closed")
	runtime.KeepAlive(instance)
	require.NoError(t, instance.Close())
}

// hCollectedDNSServer reports whether the DNS server that has tag now was collected. Not inlined:
// the test that asks must not hold the server in a slot of its own stack.
//
//go:noinline
func hCollectedDNSServer(t *testing.T, manager adapter.DNSTransportManager, tag string) func() bool {
	t.Helper()
	server, loaded := manager.Transport(tag)
	require.True(t, loaded, tag)
	return hWeak(server.(*transport.UDPTransport))
}

func hWeak[T any](value *T) func() bool {
	pointer := weak.Make(value)
	return func() bool { return pointer.Value() == nil }
}

// A rule-set file that changes while a reload replaces the rule-sets: both look at the router's
// rule-sets, the update for the process rules they hold. Run with -race.
func TestH_HotReloadWhileRuleSetUpdates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "set.json")
	content := func(process bool) []byte {
		if process {
			return []byte(`{"version": 3, "rules": [{"process_name": ["curl"]}]}`)
		}
		return []byte(`{"version": 3, "rules": [{"domain_suffix": ["example.com"]}]}`)
	}
	require.NoError(t, os.WriteFile(path, content(false), 0o644))
	config := func(extra string) string {
		return `{
			` + hQuiet + `,
			"outbounds": [{"type": "direct", "tag": "a"}, {"type": "block", "tag": "blocked"}],
			"route": {
				"rule_set": [
					{"type": "local", "tag": "file-set", "format": "source", "path": ` + strconv.Quote(path) + `}` + extra + `
				],
				"rules": [{"rule_set": "file-set", "outbound": "blocked"}],
				"final": "a"
			}
		}`
	}
	instance, ctx, _, err := hNewBox(t, config(""))
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	require.False(t, instance.Router().NeedFindProcess())

	stop := make(chan struct{})
	var writer sync.WaitGroup
	writer.Add(1)
	go func() {
		defer writer.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			_ = os.WriteFile(path, content(i%2 == 0), 0o644)
			time.Sleep(2 * time.Millisecond)
		}
	}()
	for i := range 40 {
		extra := ""
		if i%2 == 0 {
			extra = `,
					{"type": "inline", "tag": "other-set", "rules": [{"domain_suffix": "example.org"}]}`
		}
		hReload(t, instance, ctx, config(extra))
		time.Sleep(3 * time.Millisecond)
	}
	close(stop)
	writer.Wait()

	// the file-set was kept by every reload, and its updates still reach the router
	require.NoError(t, os.WriteFile(path, content(true), 0o644))
	require.Eventually(t, instance.Router().NeedFindProcess, 10*time.Second, 20*time.Millisecond,
		"a process rule in an updated rule-set turns the process search on")
	require.NoError(t, os.WriteFile(path, content(false), 0o644))
	require.Eventually(t, func() bool { return !instance.Router().NeedFindProcess() }, 10*time.Second, 20*time.Millisecond)
	require.NoError(t, instance.Close())
}

// A rule-set a reload adds brings its process rules with it: the process search is on from the
// reload, and off again when a reload takes the rule-set away.
func TestH_HotReloadRuleSetProcessRule(t *testing.T) {
	config := func(ruleSets, rules string) string {
		return `{
			` + hQuiet + `,
			"outbounds": [{"type": "direct", "tag": "a"}, {"type": "block", "tag": "blocked"}],
			"route": {"rule_set": [` + ruleSets + `], "rules": [` + rules + `], "final": "a"}
		}`
	}
	instance, ctx, _, err := hNewBox(t, config("", ""))
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	require.False(t, instance.Router().NeedFindProcess())

	result := hReload(t, instance, ctx, config(
		`{"type": "inline", "tag": "apps", "rules": [{"process_name": "curl"}]}`,
		`{"rule_set": "apps", "outbound": "blocked"}`))
	require.True(t, result.RouteRules)
	require.True(t, instance.Router().NeedFindProcess())

	hReload(t, instance, ctx, config("", ""))
	require.False(t, instance.Router().NeedFindProcess(), "no rule-set with a process rule is left")
	require.NoError(t, instance.Close())

	// a rule-set file may get a process rule at any change: the searcher is there for it from the
	// reload that adds the file, as it is from a start with it
	path := filepath.Join(t.TempDir(), "set.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"version": 3, "rules": [{"domain_suffix": ["example.com"]}]}`), 0o644))
	hasSearcher := func(instance *box.Box) bool {
		return !reflect.ValueOf(instance.Router()).Elem().FieldByName("processSearcher").IsNil()
	}
	fileSet := `{"type": "local", "tag": "file-set", "format": "source", "path": ` + strconv.Quote(path) + `}`
	started, _, _, err := hNewBox(t, config(fileSet, `{"rule_set": "file-set", "outbound": "blocked"}`))
	require.NoError(t, err)
	require.NoError(t, started.Start())
	require.True(t, hasSearcher(started))
	reloaded, ctx, _, err := hNewBox(t, config("", ""))
	require.NoError(t, err)
	require.NoError(t, reloaded.Start())
	require.False(t, hasSearcher(reloaded))
	hReload(t, reloaded, ctx, config(fileSet, `{"rule_set": "file-set", "outbound": "blocked"}`))
	require.True(t, hasSearcher(reloaded), "a reload that adds a rule-set file creates the process searcher")
	require.NoError(t, os.WriteFile(path, []byte(`{"version": 3, "rules": [{"process_name": ["curl"]}]}`), 0o644))
	require.Eventually(t, reloaded.Router().NeedFindProcess, 10*time.Second, 20*time.Millisecond)
}

// What reloads created closes with the box, like what it started with: its inbound's port is free
// and a lazy outbound of the last reload creates nothing any more.
func TestH_HotReloadedComponentsCloseWithBox(t *testing.T) {
	port := hFreeTCPPort(t)
	config := func(outbounds string) string {
		return `{
			` + hQuiet + `,
			"inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": ` + strconv.Itoa(port) + `}],
			"outbounds": [` + outbounds + `]
		}`
	}
	instance, ctx, _, err := hNewBox(t, config(`{"type": "direct", "tag": "a"}`))
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	for i := range 5 {
		hReload(t, instance, ctx, config(`{"type": "direct", "tag": "a"},
			{"type": "socks", "tag": "s`+strconv.Itoa(i)+`", "lazy": true, "server": "127.0.0.1", "server_port": 1, "detour": "a"}`))
	}
	lazy := hOutbound(t, instance, "s4").(adapter.LazyOutbound)
	require.NoError(t, instance.Close())
	listener, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	require.NoError(t, err)
	listener.Close()
	_, err = lazy.DialContext(context.Background(), "tcp", M.ParseSocksaddr("127.0.0.1:1"))
	require.ErrorContains(t, err, "closed", "an outbound a reload created closes with the box")
}

type hLogCatcher struct {
	access   sync.Mutex
	messages []string
}

func (c *hLogCatcher) WriteMessage(_ log.Level, message string) {
	c.access.Lock()
	c.messages = append(c.messages, message)
	c.access.Unlock()
}

func (c *hLogCatcher) has(part string) bool {
	c.access.Lock()
	defer c.access.Unlock()
	return slices.ContainsFunc(c.messages, func(message string) bool { return strings.Contains(message, part) })
}

// What is referenced follows a hot reload: an outbound that the new rules no longer route to has
// its idle connections closed, as it would after a restart with these rules.
func TestH_HotReloadUpdatesReferences(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "box.log")
	config := func(target string) string {
		return `{
			"log": {"output": ` + strconv.Quote(logPath) + `}, ` + hOfflineMonitoring + `,
			"outbounds": [
				{"type": "direct", "tag": "a"},
				{"type": "http", "tag": "px", "server": "127.0.0.1", "server_port": 1}
			],
			"route": {"rules": [{"domain": "example.com", "outbound": "` + target + `"}], "final": "a"}
		}`
	}
	ctx := include.Context(context.Background())
	catcher := new(hLogCatcher)
	instance, err := box.New(box.Options{Context: ctx, Options: hParseOptions(t, ctx, config("px")), PlatformLogWriter: catcher})
	require.NoError(t, err)
	defer instance.Close()
	require.NoError(t, instance.Start())
	const unreferenced = "outbound/http[px] is unreferenced"
	require.Never(t, func() bool { return catcher.has(unreferenced) }, 300*time.Millisecond, 20*time.Millisecond, "a rule routes to it")

	result := hReload(t, instance, ctx, config("a"))
	require.True(t, result.RouteRules)
	require.True(t, result.Outbounds.IsEmpty())
	require.Eventually(t, func() bool { return catcher.has(unreferenced) }, 10*time.Second, 20*time.Millisecond,
		"no rule routes to it any more")
}

// The rule-sets, the rule-set updater and the rules a hot reload created close with the box: the
// updater of a remote rule-set stops fetching, and a rule-set file is no longer watched.
func TestH_HotReloadedRuleSetsCloseWithBox(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select { // never answers until the test ends
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	defer close(release)
	path := filepath.Join(t.TempDir(), "set.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"version": 3, "rules": [{"process_name": ["curl"]}]}`), 0o644))
	config := func(ruleSets, rules string) string {
		return `{
			` + hQuiet + `,
			"outbounds": [{"type": "direct", "tag": "a"}, {"type": "block", "tag": "blocked"}],
			"route": {"rule_set": [` + ruleSets + `], "rules": [` + rules + `], "final": "a"}
		}`
	}
	updaters := func() int {
		buf := make([]byte, 16<<20)
		return strings.Count(string(buf[:runtime.Stack(buf, true)]), "(*RuleSetUpdater).loopUpdate")
	}
	before := updaters()
	instance, ctx, _, err := hNewBox(t, config("", ""))
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	for i := range 3 { // each reload replaces the updater of the one before
		hReload(t, instance, ctx, config(`
			{"type": "remote", "tag": "remote", "format": "source", "url": "`+server.URL+`/`+strconv.Itoa(i)+`"},
			{"type": "local", "tag": "file-set", "format": "source", "path": `+strconv.Quote(path)+`}`,
			`{"rule_set": ["remote", "file-set"], "outbound": "blocked"}`))
	}
	require.Eventually(t, func() bool { return updaters() == before+1 }, 10*time.Second, 20*time.Millisecond, "one updater runs")
	fileSet, loaded := instance.Router().RuleSet("file-set")
	require.True(t, loaded)
	require.True(t, fileSet.Metadata().ContainsProcessPathRule)
	require.True(t, instance.Router().NeedFindProcess())

	require.NoError(t, instance.Close())
	require.Eventually(t, func() bool { return updaters() == before }, 10*time.Second, 20*time.Millisecond,
		"the rule-set updater of the last reload still runs after the box closed")
	require.False(t, fileSet.Metadata().ContainsProcessPathRule, "a rule-set the reload created was not closed")

	rulesOnly := hParseOptions(t, ctx, config("", ""))
	_, err = instance.HotReloadWithResult(context.Background(), &rulesOnly)
	require.ErrorContains(t, err, "closed", "a closed router takes no rules")
	require.Equal(t, before, updaters())
}
