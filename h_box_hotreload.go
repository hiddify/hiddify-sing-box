package box

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"slices"
	"sort"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/monitoring"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/json"
	N "github.com/sagernet/sing/common/network"
)

// H: hot reload: apply new options to a running box without restarting it.
//
// Reloadable: outbounds, endpoints, inbounds (TUN too: closed, then opened again; one with only other
// "users" keeps running and its other users stay connected, see adapter.LiveUsersInbound and
// adapter.LiveUsersEndpoint), DNS
// servers/rules/final, route rules/rule_set/final, the log level, and the monitoring's keep top,
// interval, idle timeout, jitter measuring and test URLs. Anything else must stay the same (see
// CheckHotReload).

// HotReloadChanges lists the tags a hot reload touched.
type HotReloadChanges struct {
	Created  []string // new tags
	Replaced []string // changed, or depending on a changed or removed tag
	Removed  []string
}

func (c HotReloadChanges) IsEmpty() bool {
	return len(c.Created) == 0 && len(c.Replaced) == 0 && len(c.Removed) == 0
}

type HotReloadResult struct {
	Outbounds  HotReloadChanges // outbounds and endpoints
	DNSServers HotReloadChanges
	Inbounds   HotReloadChanges
	Users      []string // inbounds and endpoints that took a new list of users and kept running
	RouteRules bool     // route rules or rule-sets were reloaded
	DNSRules   bool
	RouteFinal bool
	DNSFinal   bool
	KeepTop    bool // the keep top options of the monitoring changed
	// the monitoring's interval, idle timeout or jitter measuring changed: set on the running
	// monitoring, nothing rebuilt (hiddify-app #2522: an auto select goal sets them)
	MonitoringSchedule bool
	// the monitoring's test URLs changed (the app's connection test URL, a subscription's
	// connection-test-url header): set on the running monitoring, which tests every outbound again
	MonitoringURLs bool
	LogLevel       bool // the log level changed: set on the running log, nothing rebuilt
	// Invalid says why outbounds and endpoints of the new config cannot be used: each has a stand-in that blocks. Everything
	// else of the config runs. A server that does not start is not here, but an error.
	Invalid []error
}

// IsEmpty says that nothing has to be rebuilt; a new log level is set either way.
func (r HotReloadResult) IsEmpty() bool {
	return r.Outbounds.IsEmpty() && r.DNSServers.IsEmpty() && r.Inbounds.IsEmpty() && len(r.Users) == 0 &&
		!r.RouteRules && !r.DNSRules && !r.RouteFinal && !r.DNSFinal && !r.KeepTop && !r.MonitoringSchedule && !r.MonitoringURLs
}

// HotReload applies options to the running box without restarting it. It returns an error,
// changing nothing, when options differ in anything that cannot be reloaded.
func (s *Box) HotReload(ctx context.Context, options *option.Options) error {
	_, err := s.HotReloadWithResult(ctx, options)
	return err
}

// HotReloadWithResult is HotReload, also reporting what was changed.
func (s *Box) HotReloadWithResult(ctx context.Context, options *option.Options) (HotReloadResult, error) {
	if options == nil {
		return HotReloadResult{}, E.New("missing options")
	}
	s.reloadAccess.Lock()
	defer s.hReloaded()
	if s.released.Load() {
		return HotReloadResult{}, net.ErrClosed
	}
	if s.halfReloaded {
		return HotReloadResult{}, errHalfReloaded
	}
	plan, err := planHotReload(s.ctx, s.runningOptions, *options, s.prepareLiveUsers)
	if err != nil {
		return HotReloadResult{}, err
	}
	if !plan.result.IsEmpty() && s.hUsesDerivedOutbounds(options) {
		return HotReloadResult{}, errDerivedOutbounds
	}
	if plan.result.LogLevel {
		s.logFactory.SetLevel(plan.logLevel)
	}
	if !plan.result.IsEmpty() {
		if err = s.applyHotReload(ctx, plan); err != nil {
			s.halfReloaded = plan.touched
			return plan.result, err
		}
		s.logger.Info("hot reloaded: outbounds ", changesSummary(plan.result.Outbounds),
			", dns servers ", changesSummary(plan.result.DNSServers),
			", inbounds ", changesSummary(plan.result.Inbounds), ", new users for ", len(plan.result.Users),
			", route rules ", plan.result.RouteRules, ", dns rules ", plan.result.DNSRules)
	}
	s.runningOptions = *options
	return plan.result, nil
}

// errHalfReloaded: what runs is neither the config before a hot reload that failed nor the one after it, so what a new one
// differs in is not known. Going back to the old config changed nothing, and removed users stayed.
var errHalfReloaded = E.New("a hot reload failed after it had changed something: restart to apply a config")

func changesSummary(changes HotReloadChanges) string {
	return F.ToString(len(changes.Created), " created, ", len(changes.Replaced), " replaced, ", len(changes.Removed), " removed")
}

// CheckHotReload returns an error unless newOptions differ from oldOptions only in what a hot
// reload can change.
func CheckHotReload(ctx context.Context, oldOptions, newOptions option.Options) error {
	var changed []string
	oldRest, newRest := oldOptions, newOptions
	for _, options := range []*option.Options{&oldRest, &newRest} {
		options.Inbounds, options.Outbounds, options.Endpoints, options.DNS, options.Route = nil, nil, nil, nil, nil
		options.Experimental = withoutReloadableMonitoring(options.Experimental)
		options.Log = withoutLevel(options.Log)
	}
	keys, err := changedKeys(ctx, &oldRest, &newRest)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if key != "experimental" {
			changed = append(changed, key)
			continue
		}
		// experimental holds many settings (monitoring, clash api, cache file): name the one
		// that changed, or the log says only "experimental"
		paths, err := changedPaths(ctx, oldRest.Experimental, newRest.Experimental, "experimental")
		if err != nil {
			return err
		}
		changed = append(changed, paths...)
	}

	oldRoute, newRoute := common.PtrValueOrDefault(oldOptions.Route), common.PtrValueOrDefault(newOptions.Route)
	for _, route := range []*option.RouteOptions{&oldRoute, &newRoute} {
		route.Rules, route.RuleSet, route.Final = nil, nil, option.OutboundReference{}
	}
	keys, err = changedKeys(ctx, &oldRoute, &newRoute)
	if err != nil {
		return err
	}
	for _, key := range keys {
		changed = append(changed, "route."+key)
	}

	oldDNS, newDNS := common.PtrValueOrDefault(oldOptions.DNS), common.PtrValueOrDefault(newOptions.DNS)
	for _, dns := range []*option.DNSOptions{&oldDNS, &newDNS} {
		dns.Servers, dns.Rules, dns.Final = nil, nil, ""
	}
	keys, err = changedKeys(ctx, &oldDNS, &newDNS)
	if err != nil {
		return err
	}
	for _, key := range keys {
		changed = append(changed, "dns."+key)
	}
	if len(changed) > 0 {
		return E.New("hot reload cannot change: ", strings.Join(changed, ", "))
	}
	return nil
}

// IsTunChanged reports whether options differ from the running options in their TUN inbounds,
// which a hot reload recreates (re-opening the TUN device).
func (s *Box) IsTunChanged(ctx context.Context, options *option.Options) (bool, error) {
	if options == nil {
		return false, E.New("missing options")
	}
	s.reloadAccess.Lock()
	running := s.runningOptions
	s.reloadAccess.Unlock()
	oldTUN, err := tunInbounds(s.ctx, running)
	if err != nil {
		return false, err
	}
	newTUN, err := tunInbounds(s.ctx, *options)
	if err != nil {
		return false, err
	}
	return !bytes.Equal(oldTUN, newTUN), nil
}

// changedKeys returns the top-level JSON fields that differ.
func changedKeys(ctx context.Context, oldValue, newValue any) ([]string, error) {
	oldContent, err := json.MarshalContext(ctx, oldValue)
	if err != nil {
		return nil, err
	}
	newContent, err := json.MarshalContext(ctx, newValue)
	if err != nil {
		return nil, err
	}
	if bytes.Equal(oldContent, newContent) {
		return nil, nil
	}
	var oldFields, newFields map[string]json.RawMessage
	_ = json.Unmarshal(oldContent, &oldFields)
	_ = json.Unmarshal(newContent, &newFields)
	var keys []string
	for key, value := range newFields {
		if !bytes.Equal(value, oldFields[key]) {
			keys = append(keys, key)
		}
	}
	for key := range oldFields {
		if _, ok := newFields[key]; !ok {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys, nil
}

// changedPaths returns the dotted paths of the JSON fields that differ, down to the deepest object
// both sides have; prefix names the values themselves.
func changedPaths(ctx context.Context, oldValue, newValue any, prefix string) ([]string, error) {
	oldContent, err := json.MarshalContext(ctx, oldValue)
	if err != nil {
		return nil, err
	}
	newContent, err := json.MarshalContext(ctx, newValue)
	if err != nil {
		return nil, err
	}
	paths := changedRawPaths(oldContent, newContent, prefix)
	sort.Strings(paths)
	return paths, nil
}

func changedRawPaths(oldContent, newContent []byte, prefix string) []string {
	if bytes.Equal(oldContent, newContent) {
		return nil
	}
	var oldFields, newFields map[string]json.RawMessage
	if json.Unmarshal(oldContent, &oldFields) != nil || json.Unmarshal(newContent, &newFields) != nil ||
		oldFields == nil || newFields == nil {
		return []string{prefix}
	}
	var paths []string
	for key, value := range newFields {
		paths = append(paths, changedRawPaths(oldFields[key], value, prefix+"."+key)...)
	}
	for key, value := range oldFields {
		if _, ok := newFields[key]; !ok {
			paths = append(paths, changedRawPaths(value, nil, prefix+"."+key)...)
		}
	}
	return paths
}

func tunInbounds(ctx context.Context, options option.Options) ([]byte, error) {
	var tun []option.Inbound
	for i, inbound := range options.Inbounds {
		if inbound.Type == C.TypeTun {
			if inbound.Tag == "" {
				inbound.Tag = F.ToString(i)
			}
			tun = append(tun, inbound)
		}
	}
	return json.MarshalContext(ctx, tun)
}

const (
	hotReloadOutbound = "outbound"
	hotReloadEndpoint = "endpoint"
	hotReloadDNS      = "dns"
	hotReloadInbound  = "inbound"
)

type hotReloadItem struct {
	kind    string
	tag     string
	typ     string
	options any
	// what to create for an outbound or endpoint: typ and options, or the stand-in of a lazy one
	// (lazyOutbound, lazyEndpoint); nil for the other kinds. Asked only of what is created: finding it out
	// reads the whole options
	toCreate     func() (string, any)
	content      [sha256.Size]byte // of its JSON: the text of a long profile is over 1 MB, twice
	dependencies []string
	index        int
}

type hotReloadItems map[string]*hotReloadItem

func (items hotReloadItems) add(ctx context.Context, item *hotReloadItem, value any) error {
	if item.tag == "" {
		item.tag = F.ToString(item.index) // as New does
	}
	if _, loaded := items[item.tag]; loaded {
		return E.New("duplicate ", item.kind, " tag: ", item.tag)
	}
	content, err := json.MarshalContext(ctx, value)
	if err != nil {
		return E.Cause(err, "marshal ", item.kind, " ", item.tag)
	}
	item.content = sha256.Sum256(content)
	switch item.kind {
	case hotReloadOutbound, hotReloadEndpoint:
		item.dependencies = outboundDependencies(content)
	case hotReloadDNS:
		item.dependencies = stringList(content, "servers")
	}
	items[item.tag] = item
	return nil
}

func outboundItems(ctx context.Context, options option.Options) (hotReloadItems, error) {
	items := make(hotReloadItems)
	for i := range options.Outbounds {
		outbound := &options.Outbounds[i]
		item := &hotReloadItem{kind: hotReloadOutbound, tag: outbound.Tag, typ: outbound.Type, options: outbound.Options, index: i}
		item.toCreate = func() (string, any) { return lazyOutbound(ctx, *outbound) }
		if err := items.add(ctx, item, outbound); err != nil {
			return nil, err
		}
	}
	for i := range options.Endpoints {
		endpoint := &options.Endpoints[i]
		item := &hotReloadItem{kind: hotReloadEndpoint, tag: endpoint.Tag, typ: endpoint.Type, options: endpoint.Options, index: i}
		item.toCreate = func() (string, any) {
			created := *endpoint
			created.Tag = item.tag // also when it has none: add numbers it, as New does
			return lazyEndpoint(ctx, created)
		}
		if err := items.add(ctx, item, endpoint); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func dnsServerItems(ctx context.Context, options option.Options) (hotReloadItems, error) {
	items := make(hotReloadItems)
	if options.DNS == nil {
		return items, nil
	}
	for i := range options.DNS.Servers {
		server := &options.DNS.Servers[i]
		if err := items.add(ctx, &hotReloadItem{kind: hotReloadDNS, tag: server.Tag, typ: server.Type, options: server.Options, index: i}, server); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func inboundItems(ctx context.Context, options option.Options) (hotReloadItems, error) {
	items := make(hotReloadItems)
	for i := range options.Inbounds {
		inbound := &options.Inbounds[i]
		if err := items.add(ctx, &hotReloadItem{kind: hotReloadInbound, tag: inbound.Tag, typ: inbound.Type, options: inbound.Options, index: i}, inbound); err != nil {
			return nil, err
		}
	}
	return items, nil
}

// outboundDependencies returns the tags an outbound/endpoint uses: every "detour" (also nested,
// e.g. a WARP profile's) and a group's "outbounds".
func outboundDependencies(content []byte) []string {
	if !bytes.Contains(content, []byte(`"detour"`)) && !bytes.Contains(content, []byte(`"outbounds"`)) {
		return nil
	}
	var value any
	if json.Unmarshal(content, &value) != nil {
		return nil
	}
	var dependencies []string
	var walk func(value any)
	walk = func(value any) {
		switch v := value.(type) {
		case map[string]any:
			for key, field := range v {
				if detour := referenceTag(field); key == "detour" && detour != "" {
					dependencies = append(dependencies, detour)
				} else {
					walk(field)
				}
			}
		case []any:
			for _, field := range v {
				walk(field)
			}
		}
	}
	walk(value)
	fields, _ := value.(map[string]any)
	return append(dependencies, stringsOf(fields["outbounds"])...)
}

// referenceTag is the tag of an outbound reference: a tag, or an object with one and parameters.
func referenceTag(field any) string {
	if reference, isObject := field.(map[string]any); isObject {
		field = reference["tag"]
	}
	tag, _ := field.(string)
	return tag
}

// stringList returns a top-level string list field (a group's members).
func stringList(content []byte, key string) []string {
	var fields map[string]any
	if json.Unmarshal(content, &fields) != nil {
		return nil
	}
	return stringsOf(fields[key])
}

// stringsOf returns the strings of a decoded JSON list.
func stringsOf(field any) []string {
	values, _ := field.([]any)
	var list []string
	for _, value := range values {
		if tag := referenceTag(value); tag != "" {
			list = append(list, tag)
		}
	}
	return list
}

type hotReloadDiff struct {
	oldItems, newItems hotReloadItems
	order              []string // tags to create or replace, dependencies first
}

// diffItems finds the created, changed and removed tags; an item that depends on a changed or
// removed one is replaced too, as it holds the old instance.
func diffItems(oldItems, newItems hotReloadItems, changes *HotReloadChanges) (*hotReloadDiff, error) {
	recreate := make(map[string]bool)
	dirty := make(map[string]bool)
	for tag, item := range newItems {
		old, existed := oldItems[tag]
		switch {
		case !existed:
			changes.Created = append(changes.Created, tag)
		case old.kind != item.kind || old.content != item.content:
			changes.Replaced = append(changes.Replaced, tag)
		default:
			continue
		}
		recreate[tag] = true
		dirty[tag] = true
	}
	for tag := range oldItems {
		if _, kept := newItems[tag]; !kept {
			changes.Removed = append(changes.Removed, tag)
			dirty[tag] = true
		}
	}
	for changed := true; changed; {
		changed = false
		for tag, item := range newItems {
			if recreate[tag] {
				continue
			}
			for _, dependency := range item.dependencies {
				if dirty[dependency] {
					recreate[tag] = true
					dirty[tag] = true
					changes.Replaced = append(changes.Replaced, tag)
					changed = true
					break
				}
			}
		}
	}
	sort.Strings(changes.Created)
	sort.Strings(changes.Replaced)
	sort.Strings(changes.Removed)
	order, err := hotReloadOrder(newItems, recreate)
	if err != nil {
		return nil, err
	}
	return &hotReloadDiff{oldItems: oldItems, newItems: newItems, order: order}, nil
}

// hotReloadOrder sorts the tags to recreate so that each comes after the recreated tags it uses
// (a group starts by looking up its members).
func hotReloadOrder(items hotReloadItems, recreate map[string]bool) ([]string, error) {
	tags := make([]string, 0, len(recreate))
	for tag := range recreate {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	const (
		unvisited = iota
		visiting
		done
	)
	state := make(map[string]int)
	order := make([]string, 0, len(tags))
	var visit func(tag string) error
	visit = func(tag string) error {
		switch state[tag] {
		case visiting:
			return E.New("dependency cycle at ", tag)
		case done:
			return nil
		}
		state[tag] = visiting
		for _, dependency := range items[tag].dependencies {
			if recreate[dependency] {
				if err := visit(dependency); err != nil {
					return err
				}
			}
		}
		state[tag] = done
		order = append(order, tag)
		return nil
	}
	for _, tag := range tags {
		if err := visit(tag); err != nil {
			return nil, err
		}
	}
	return order, nil
}

type hotReloadPlan struct {
	result      HotReloadResult
	outbounds   *hotReloadDiff
	dnsServers  *hotReloadDiff
	inbounds    *hotReloadDiff
	newOptions  option.Options
	updateUsers []func() error // of the endpoints that keep running

	touched bool // something is changed already, so a failure leaves neither the old config nor the new one

	liveInbounds map[string]bool // the inbounds that took a new list of users, see updateLiveUsers
	ruleSetsNew  bool            // the route rule-sets changed, so DNS rules must be rebuilt too
	logLevel     log.Level       // the new level, when result.LogLevel
}

// prepareUsers returns what gives an endpoint the users of its new options, or nil when it has to be replaced.
func planHotReload(ctx context.Context, oldOptions, newOptions option.Options, prepareUsers func(old, new *hotReloadItem) (func() error, error)) (*hotReloadPlan, error) {
	if err := CheckHotReload(ctx, oldOptions, newOptions); err != nil {
		return nil, err
	}
	plan := &hotReloadPlan{newOptions: newOptions}
	diff := func(collect func(context.Context, option.Options) (hotReloadItems, error), changes *HotReloadChanges) (*hotReloadDiff, error) {
		oldItems, err := collect(ctx, oldOptions)
		if err != nil {
			return nil, E.Cause(err, "running options")
		}
		newItems, err := collect(ctx, newOptions)
		if err != nil {
			return nil, err
		}
		for tag, item := range newItems {
			old, existed := oldItems[tag]
			if !existed || item.kind != hotReloadEndpoint || old.kind != item.kind || old.content == item.content {
				continue
			}
			update, err := prepareUsers(old, item)
			if err != nil {
				return nil, E.Cause(err, "users of endpoint ", tag)
			}
			if update != nil {
				old.content = item.content // for the diff nothing changed: what goes through it stays too
				plan.result.Users = append(plan.result.Users, tag)
				plan.updateUsers = append(plan.updateUsers, update)
			}
		}
		sort.Strings(plan.result.Users)
		return diffItems(oldItems, newItems, changes)
	}
	var err error
	if plan.outbounds, err = diff(outboundItems, &plan.result.Outbounds); err != nil {
		return nil, err
	}
	if plan.dnsServers, err = diff(dnsServerItems, &plan.result.DNSServers); err != nil {
		return nil, err
	}
	if plan.inbounds, err = diff(inboundItems, &plan.result.Inbounds); err != nil {
		return nil, err
	}

	oldRoute, newRoute := common.PtrValueOrDefault(oldOptions.Route), common.PtrValueOrDefault(newOptions.Route)
	ruleSetsChanged, err := contentChanged(ctx, oldRoute.RuleSet, newRoute.RuleSet)
	if err != nil {
		return nil, err
	}
	rulesChanged, err := contentChanged(ctx, oldRoute.Rules, newRoute.Rules)
	if err != nil {
		return nil, err
	}
	plan.ruleSetsNew = ruleSetsChanged
	plan.result.RouteRules = ruleSetsChanged || rulesChanged
	plan.result.RouteFinal = oldRoute.Final.Tag != newRoute.Final.Tag

	oldDNS, newDNS := common.PtrValueOrDefault(oldOptions.DNS), common.PtrValueOrDefault(newOptions.DNS)
	dnsRulesChanged, err := contentChanged(ctx, oldDNS.Rules, newDNS.Rules)
	if err != nil {
		return nil, err
	}
	// DNS rules hold the route rule-sets they use
	plan.result.DNSRules = dnsRulesChanged || (ruleSetsChanged && len(newDNS.Rules) > 0)
	plan.result.DNSFinal = oldDNS.Final != newDNS.Final
	if plan.result.KeepTop, err = contentChanged(ctx, keepTopOptions(oldOptions), keepTopOptions(newOptions)); err != nil {
		return nil, err
	}
	if plan.result.MonitoringSchedule, err = contentChanged(ctx, monitoringSchedule(oldOptions), monitoringSchedule(newOptions)); err != nil {
		return nil, err
	}
	plan.result.MonitoringURLs = !slices.Equal(monitoringURLs(oldOptions), monitoringURLs(newOptions))
	oldLevel, err := logLevel(oldOptions.Log)
	if err != nil {
		return nil, E.Cause(err, "running options")
	}
	if plan.logLevel, err = logLevel(newOptions.Log); err != nil {
		return nil, err
	}
	plan.result.LogLevel = plan.logLevel != oldLevel
	return plan, nil
}

// logLevel is the level a log of these options runs at, as log.New sets it: trace when unset.
func logLevel(options *option.LogOptions) (log.Level, error) {
	if options == nil || options.Level == "" {
		return log.LevelTrace, nil
	}
	level, err := log.ParseLevel(options.Level)
	if err != nil {
		return 0, E.Cause(err, "parse log level")
	}
	return level, nil
}

// withoutLevel is the log options without the level, which a hot reload can change: a trace
// session from the app's Report a problem, its end, or a level picked on the logs page used to
// restart the core, and the VPN with it (hiddify-app #2637).
// Log options that hold only a level count as none, as log.New reads them.
func withoutLevel(options *option.LogOptions) *option.LogOptions {
	if options == nil {
		return nil
	}
	rest := *options
	rest.Level = ""
	if rest == (option.LogOptions{DisableColor: rest.DisableColor}) {
		return nil
	}
	return &rest
}

// keepTopOptions are the keep top options of the monitoring, which a hot reload can change.
func keepTopOptions(options option.Options) *option.KeepTopOptions {
	if options.Experimental == nil || options.Experimental.Monitoring == nil {
		return nil
	}
	return options.Experimental.Monitoring.KeepTop
}

// monitoringSchedule is what of the monitoring options SetSchedule applies: the interval, the
// idle timeout, jitter measuring, the transfer check and the failure check.
func monitoringSchedule(options option.Options) option.MonitoringOptions {
	if options.Experimental == nil || options.Experimental.Monitoring == nil {
		return option.MonitoringOptions{}
	}
	monitoringOptions := options.Experimental.Monitoring
	return option.MonitoringOptions{
		Interval:      monitoringOptions.Interval,
		IdleTimeout:   monitoringOptions.IdleTimeout,
		MeasureJitter: monitoringOptions.MeasureJitter,
		TransferCheck: monitoringOptions.TransferCheck,
		FailureCheck:  monitoringOptions.FailureCheck,
	}
}

// monitoringURLs is the test URLs of the monitoring, which a hot reload can change.
func monitoringURLs(options option.Options) []string {
	if options.Experimental == nil || options.Experimental.Monitoring == nil {
		return nil
	}
	return options.Experimental.Monitoring.URLs
}

// withoutReloadableMonitoring is experimental without the monitoring options a hot reload can
// change (keep top, the schedule, the test URLs), for comparing the rest.
func withoutReloadableMonitoring(experimental *option.ExperimentalOptions) *option.ExperimentalOptions {
	if experimental == nil || experimental.Monitoring == nil {
		return experimental
	}
	rest := *experimental
	monitoringRest := *experimental.Monitoring
	monitoringRest.KeepTop = nil
	monitoringRest.Interval, monitoringRest.IdleTimeout, monitoringRest.MeasureJitter = 0, 0, false
	monitoringRest.TransferCheck = nil
	monitoringRest.FailureCheck = nil
	monitoringRest.URLs = nil
	rest.Monitoring = &monitoringRest
	return &rest
}

func contentChanged(ctx context.Context, oldValue, newValue any) (bool, error) {
	oldContent, err := json.MarshalContext(ctx, oldValue)
	if err != nil {
		return false, err
	}
	newContent, err := json.MarshalContext(ctx, newValue)
	if err != nil {
		return false, err
	}
	return !bytes.Equal(oldContent, newContent), nil
}

type hotReloadSelector interface {
	Selected(network string) adapter.Outbound
	SelectOutbound(tag string) bool
}

func (s *Box) applyHotReload(ctx context.Context, plan *hotReloadPlan) error {
	beforeInbounds := plan.result
	beforeInbounds.Inbounds, beforeInbounds.Users = HotReloadChanges{}, nil
	plan.touched = !beforeInbounds.IsEmpty() // the inbounds are the last ones, see updateLiveUsers
	outbounds := plan.outbounds
	// a tag that moves between outbound and endpoint first leaves its old manager
	for tag, old := range outbounds.oldItems {
		if item, kept := outbounds.newItems[tag]; kept && item.kind != old.kind {
			s.hotReloadRemove(old)
		}
	}
	selections := make(map[string]string)
	for _, tag := range outbounds.order {
		if outbound, loaded := s.outbound.Outbound(tag); loaded {
			if selector, isSelector := outbound.(hotReloadSelector); isSelector {
				if selected := selector.Selected(N.NetworkTCP); selected != nil {
					selections[tag] = selected.Tag()
				}
			}
		}
	}
	// endpoints that listen go first, all of them, as inbounds do: what comes takes their ports
	closed := make(map[string]bool)
	for _, tag := range append(append([]string(nil), plan.result.Outbounds.Removed...), plan.result.Outbounds.Replaced...) {
		old := outbounds.oldItems[tag]
		if item, kept := outbounds.newItems[tag]; old.kind == hotReloadEndpoint && (!kept || item.kind == old.kind) && endpointListens(old) {
			s.hotReloadRemove(old)
			closed[tag] = true
		}
	}
	for _, tag := range outbounds.order {
		if err := s.hotReloadCreate(plan, outbounds.newItems[tag]); err != nil {
			return err
		}
	}
	for _, tag := range plan.dnsServers.order {
		if err := s.hotReloadCreate(plan, plan.dnsServers.newItems[tag]); err != nil {
			return err
		}
	}
	newDNS := common.PtrValueOrDefault(plan.newOptions.DNS)
	newRoute := common.PtrValueOrDefault(plan.newOptions.Route)
	if plan.result.DNSFinal {
		if err := s.dnsTransport.SetDefaultTag(newDNS.Final); err != nil {
			return err
		}
	}
	if plan.result.RouteRules {
		if err := s.router.ReloadRules(ctx, newRoute.Rules, newRoute.RuleSet); err != nil {
			return E.Cause(err, "reload route rules")
		}
	}
	if plan.result.DNSRules {
		if err := s.dnsRouter.ReloadRules(newDNS.Rules); err != nil {
			return err
		}
	}
	if plan.result.RouteRules || plan.result.DNSRules {
		// a new wifi_ssid or wifi_bssid rule needs the Wi-Fi monitor, which only started if the
		// rules at the start needed it
		s.network.HReloadWIFIRules(ctx, newRoute.Rules, newDNS.Rules)
	}
	// also when the outbounds changed under the same final: the default holds the instance, and
	// replacing an endpoint does not tell the outbound manager, so it kept the closed one
	if plan.result.RouteFinal || !plan.result.Outbounds.IsEmpty() {
		if err := s.outbound.SetDefaultTag(newRoute.Final.Tag); err != nil {
			return err
		}
	}
	for _, tag := range plan.result.Outbounds.Removed {
		if !closed[tag] {
			s.hotReloadRemove(outbounds.oldItems[tag])
		}
	}
	for _, tag := range plan.result.DNSServers.Removed {
		s.hotReloadRemove(plan.dnsServers.oldItems[tag])
	}
	if !plan.result.DNSServers.IsEmpty() || plan.result.DNSFinal {
		// the cached answers are of the servers before: names stayed unfiltered for a day after the user
		// chose a filtering server
		s.dnsRouter.ClearCache()
	}
	// servers: one with nothing new but its users keeps running. Of the other inbounds the old one goes
	// first, so a changed inbound can listen on the same port
	inbounds := plan.inbounds
	if err := s.updateLiveUsers(plan); err != nil {
		return err
	}
	plan.touched = true
	for _, tag := range append(append([]string(nil), plan.result.Inbounds.Removed...), plan.result.Inbounds.Replaced...) {
		s.hotReloadRemove(inbounds.oldItems[tag])
	}
	for _, tag := range inbounds.order {
		if plan.liveInbounds[tag] { // not plan.result.Users: an endpoint in it may have the same tag
			continue
		}
		if err := s.hotReloadCreate(plan, inbounds.newItems[tag]); err != nil {
			return err
		}
	}
	for tag, selected := range selections {
		if outbound, loaded := s.outbound.Outbound(tag); loaded {
			if selector, isSelector := outbound.(hotReloadSelector); isSelector {
				selector.SelectOutbound(selected)
			}
		}
	}
	if plan.result.RouteRules || plan.result.RouteFinal || !plan.result.Outbounds.IsEmpty() {
		if monitor := monitoring.Get(s.ctx); monitor != nil {
			monitor.ForgetRoutes()
		}
	}
	if !plan.result.Outbounds.IsEmpty() {
		if monitor := monitoring.Get(s.ctx); monitor != nil {
			if err := monitor.Reload(); err != nil {
				return E.Cause(err, "reload outbound monitoring")
			}
		}
	}
	if plan.result.MonitoringSchedule {
		if monitor := monitoring.Get(s.ctx); monitor != nil {
			monitor.SetSchedule(monitoringSchedule(plan.newOptions))
		}
	}
	if plan.result.KeepTop {
		if monitor := monitoring.Get(s.ctx); monitor != nil {
			monitor.SetKeepTop(keepTopOptions(plan.newOptions))
		}
	}
	if plan.result.MonitoringURLs {
		if monitor := monitoring.Get(s.ctx); monitor != nil {
			monitor.SetURLs(option.MonitoringOptions{URLs: monitoringURLs(plan.newOptions)})
		}
	}
	// what is referenced is read from the options: the rules, each outbound's resolver
	s.referenceManager.Reload(plan.newOptions)
	return nil
}

// endpointListens says that an endpoint is there for what comes in (a WireGuard with a listen
// port, a server): what cannot be lazy. A client is replaced the other way round, the new one
// started before the old one closes, so its tag is never without an endpoint.
func endpointListens(item *hotReloadItem) bool {
	_, client := lazyEndpointOptions(item.typ, item.options)
	return !client
}

// hotReloadCreate creates (or replaces) an item the way New does, including the invalid
// placeholder for an outbound/endpoint that fails. A server that does not start, because its port is
// taken, is an error, as at the start.
func (s *Box) hotReloadCreate(plan *hotReloadPlan, item *hotReloadItem) error {
	name := F.ToString(item.kind, "/", item.typ, "[", item.tag, "]")
	logger := s.logFactory.NewLogger(name)
	var err error
	switch item.kind {
	case hotReloadDNS:
		err = s.dnsTransport.Create(s.ctx, logger, item.tag, item.typ, item.options)
	case hotReloadInbound:
		err = s.inbound.Create(s.ctx, s.router, logger, item.tag, item.typ, item.options)
	}
	if item.kind == hotReloadDNS || item.kind == hotReloadInbound {
		if err != nil {
			return E.Cause(err, "hot reload ", name)
		}
		return nil
	}
	create := s.outbound.Create
	if item.kind == hotReloadEndpoint {
		create = s.outbound.CreateEndpoint
	}
	createType, createOptions := item.toCreate()
	ctx := s.ctx
	if item.kind != hotReloadOutbound || createType != C.TypeHLazy { // as in New: an outbound's stand-in adds it later
		ctx = adapter.WithContext(ctx, &adapter.InboundContext{Outbound: item.tag})
	}
	err = create(ctx, s.router, logger, item.tag, createType, createOptions)
	if err == nil {
		return nil
	}
	if item.kind == hotReloadEndpoint && endpointListens(item) && errors.As(err, new(*adapter.HStartError)) {
		return E.Cause(err, "hot reload ", name)
	}
	invalid := E.Cause(err, "hot reload ", name)
	s.logger.Error(invalid)
	plan.result.Invalid = append(plan.result.Invalid, invalid)
	err = create(ctx, s.router, logger, item.tag, C.TypeHInvalidConfig,
		&option.HInvalidOptions{InvalidConfig: item.options, OriginalType: item.typ, Err: E.Cause(err, "initialize ", name)})
	if err != nil {
		return E.Cause(err, "hot reload ", name)
	}
	return nil
}

func (s *Box) hotReloadRemove(item *hotReloadItem) {
	var err error
	switch item.kind {
	case hotReloadOutbound, hotReloadEndpoint:
		err = s.outbound.RemoveForReload(item.tag)
	case hotReloadDNS:
		err = s.dnsTransport.RemoveForReload(item.tag)
	case hotReloadInbound:
		err = s.inbound.Remove(item.tag)
	}
	if err != nil {
		s.logger.Warn(E.Cause(err, "hot reload: remove ", item.kind, " ", item.tag))
	}
}
