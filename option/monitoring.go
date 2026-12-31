package option

import "github.com/sagernet/sing/common/json/badoption"

type MonitoringOptions struct {
	Interval       badoption.Duration `json:"interval,omitempty"`
	URLs           []string           `json:"urls,omitempty"`       //H
	IpInfoURL      string             `json:"ipinfo_url,omitempty"` //H subscription `ipinfo-url`
	Workers        int                `json:"workers,omitempty"`
	DebounceWindow badoption.Duration `json:"debounce_window,omitempty"`
	URLTestTimeout badoption.Duration `json:"url_test_timeout,omitempty"`
	IdleTimeout    badoption.Duration `json:"idle_timeout,omitempty"`
	// H: a test asked for (a tap, a selection) is one attempt: with no answer by the first of
	// these it shows as being tested, unless it worked before; the last is its deadline. The answer
	// shows at once. Empty is 2s, 4s, 10s.
	OnDemandTimeouts badoption.Listable[badoption.Duration] `json:"on_demand_timeouts,omitempty"` //H
	// H: the least time between the end of an outbound's last test and one that failed connections
	// through it ask for, or its selection by a group. Empty is 30s.
	RetestGap badoption.Duration `json:"retest_gap,omitempty"` //H
	// H: how many results of outbounds that worked and are no longer in the config are kept with
	// the saved ones, the newest: a profile used again starts from what worked in it, not from
	// nothing. 1000 when 0; below 0, none. Kept without the names and addresses of the servers.
	Remembered int `json:"remembered,omitempty"` //H
	// H: retired, no effect. The monitoring no longer probes an IPv6 address through the
	// outbounds: it learns their IPv6 from the connections the router carries, see the route
	// option ipv6_fallback. Kept so a config that set it still loads.
	IPv6Probe badoption.Listable[string] `json:"ipv6_probe,omitempty"` //H
	// H: after an outbound's URL test answers, the same URL is fetched once more over the test
	// host's IPv6 address through the outbound, to learn whether it carries IPv6, once per
	// outbound per run; the answer is cached with its URL test results (adapter.URLTestHistory.IPv6)
	// and serves dns rule ipv6_by_outbound and rule ipv6_unavailable_via. Off by default: only
	// worth it when the apps get IPv6 at all.
	VerifyIPv6 bool `json:"verify_ipv6,omitempty"` //H
	// H: outbounds whose IPv6 is declared, by tag (a link's ipv6=1 or ipv6=0): known from the
	// start, until a verification or their own connections say otherwise.
	IPv6Declared map[string]bool `json:"ipv6_declared,omitempty"` //H
	// H: of the lazy outbounds ("lazy": true), use only the fastest few, found a few at a time;
	// the others rest: not tested, not used by a group, and so never created. See KeepTopOptions.
	KeepTop *KeepTopOptions `json:"keep_top,omitempty"` //H
	// H: after an outbound's URL test answers, time a few round trips over one more connection
	// through it and keep how much they vary (adapter.URLTestHistory.Jitter), for a balancer with
	// jitter_weight. Off by default: it costs a connection and a few requests per test.
	MeasureJitter bool `json:"measure_jitter,omitempty"` //H
	// H: after each cycle, the fastest few members of every group must carry an upload, a
	// download, or both, of the sizes set, through an endpoint (a real speed test); once one
	// member of a group has, a member that failed ranks behind every member that did not. Off
	// when unset, without endpoints, or with neither an upload nor a download. See
	// TransferCheckOptions.
	TransferCheck *TransferCheckOptions `json:"transfer_check,omitempty"` //H
	// H: an outbound whose last test answered, but whose connections to several sites now fail
	// (to open, or closed unanswered) within a short time, is tested at once, with the sites that
	// failed, and marked failed when they still fail, instead of at the next cycle: the groups move
	// off a dead server in seconds, not minutes. Off when unset. See FailureCheckOptions.
	FailureCheck *FailureCheckOptions `json:"failure_check,omitempty"` //H
}

// FailureCheckOptions are the options of the failure check (common/monitoring/h_failure_check.go).
// The connections the router opens through an outbound tell that it went down long before its
// next periodic test. //H
type FailureCheckOptions struct {
	// Failures is how many different destinations (hosts) must fail through an outbound (not
	// open, or be closed before any answer while the app waited), within window and with no
	// connection through it answered meanwhile, for it to be tested for them; 5 when 0. When not
	// that many of them answered before, through any outbound, they may be down themselves, and the
	// outbound is compared with others.
	Failures int `json:"failures,omitempty"`
	// Window is how long the failures are counted for, from the first; 30s when 0.
	Window badoption.Duration `json:"window,omitempty"`
	// MinInterval is how long after its last test an outbound may be marked for its failures, and
	// the least time between two failure checks of it; 30s when 0.
	MinInterval badoption.Duration `json:"min_interval,omitempty"`
	// DisableComparison keeps failure checks from trying a failed site through another outbound,
	// which would show it the name of the site. Without it only the outbounds that the route rules
	// allow the site are tried. Sites that never answered then start no check.
	DisableComparison bool `json:"disable_comparison,omitempty"`
}

// TransferCheckOptions are the options of the transfer check (common/monitoring/h_transfer.go). A
// URL test is one small request: an outbound that answers it but stalls an upload, or a stream
// past its first kilobytes, looked the fastest. //H
type TransferCheckOptions struct {
	// Endpoints are base URLs of the speed test contract: POST <endpoint>/__up takes the upload,
	// GET <endpoint>/__down?bytes=<n> sends n bytes. The next is tried when one fails. None: off.
	Endpoints badoption.Listable[string] `json:"endpoints,omitempty"`
	// UploadBytes is the size of the upload; 0 checks no upload.
	UploadBytes int `json:"upload_bytes,omitempty"`
	// DownloadBytes is the size of the download; 0 checks no download. With both 0: off.
	DownloadBytes int `json:"download_bytes,omitempty"`
	// Candidates is how many members of each group are checked: the fastest working ones by
	// delay, and the one the group has selected; 4 when 0.
	Candidates int `json:"candidates,omitempty"`
	// Timeout is how long one outbound has for both transfers at one endpoint, three times as
	// long over a DNS tunnel, as for its URL test; 10s when 0.
	Timeout badoption.Duration `json:"timeout,omitempty"`
	// Concurrency is how many outbounds are checked at once; 0 is the monitoring's workers.
	// With 1 each is checked alone: the checks do not share the device's bandwidth, so their
	// transfer times compare (a balancer's transfer_weight).
	Concurrency int `json:"concurrency,omitempty"`
	// Rest is how many times as long as the transfers of an outbound kept the line busy the next one waits, so
	// the check leaves most of the line to the user's own connections. Without it a check of several downloads
	// takes half of a weak line until the last is over, and a video stops. The line is taken to be busy no longer
	// than the fastest outbound of the check took, and all the waits take one interval at most. No wait when
	// 0; it needs a concurrency below the number of outbounds checked, as those that run at once wait for no other.
	Rest float64 `json:"rest,omitempty"`
}

// KeepTopOptions are the options of keep top (common/monitoring/h_keep_top.go). //H
type KeepTopOptions struct {
	// Count is how many lazy outbounds to keep in use: the fastest. 0, with answering,
	// countries or same_country, is all that fit those.
	Count int `json:"count,omitempty"`
	// Answering keeps every lazy outbound that answers, and puts one that stops answering to
	// rest; count is not used.
	Answering bool `json:"answering,omitempty"`
	// Countries keeps only the outbounds whose exit is in one of these countries (two-letter
	// codes), by the IP lookup of their test, or the flag in their tag before it.
	Countries badoption.Listable[string] `json:"countries,omitempty"`
	// SameCountry keeps only the outbounds whose server is in the country of their exit, by the IP
	// lookups of their test; with countries, both must hold. An outbound with no single server on
	// the internet to compare is kept. A pinned or selected outbound is used wherever it is.
	SameCountry bool `json:"same_country,omitempty"`
	// MaxDelay, above 0, keeps only the outbounds whose ping is at most this: a slower one counts
	// as one that does not answer, goes to rest, and another takes its place. With count 0 it
	// keeps all that are fast enough. A pinned or selected outbound is used whatever its ping.
	MaxDelay badoption.Duration `json:"max_delay,omitempty"`
	// Batch is how many outbounds are tested at a time, beside the best found so far: 10 when
	// 0, all of them at once below 0.
	Batch int `json:"batch,omitempty"`
	// Quick ends the pick once the outbounds still to test were slower at their last test than
	// the ones found, instead of testing all of them.
	Quick bool `json:"quick,omitempty"`
	// FirstFound ends a pick once count of the outbounds tested in it answer, without testing
	// the others; they are tested in the same order, the fastest of the last pings first. For a
	// large profile of which few work. A refresh pick still looks at the ones at rest, and a
	// faster one takes the place of the slowest kept. No effect with answering, nor count 0.
	FirstFound bool `json:"first_found,omitempty"`
	// FirstFoundCount is how many must answer before first_found ends a pick; the count fastest
	// of them are kept. More than count gives the pick a choice among those that work, instead of
	// keeping the first count that answer, fast or not. count when below it (or 0).
	FirstFoundCount int `json:"first_found_count,omitempty"`
	// Pinned are the tags of lazy outbounds that are always in use, whatever their ping, as the
	// one a selector has selected is, beside the count fastest.
	Pinned badoption.Listable[string] `json:"pinned,omitempty"`
	// Helpers are the tags of lazy outbounds that are there only for others to go through (their
	// detour): keep top does not choose them and they take no place of count. One rests but while an
	// outbound in use goes through it. For ones no group has as a member.
	Helpers badoption.Listable[string] `json:"helpers,omitempty"`
	// Refresh is how often, while as many are kept as may be, a pick goes through the ones at
	// rest again: a faster one takes the place of the slowest kept. With quick it tests the ones
	// that may beat the kept ones, and an outbound that answered before and failed more than
	// refresh ago. 1 hour when 0; below 0, never.
	Refresh badoption.Duration `json:"refresh,omitempty"`
	// Groups each keep the count fastest of their own lazy outbounds in use too, beside the
	// count fastest of all, as pinned ones: a group of a few outbounds (a routing rule's) would
	// otherwise often have none of them in use, and use the first one, untested.
	Groups []KeepTopGroupOptions `json:"groups,omitempty"`
	// Separate are lazy outbounds with a keep top of their own: the options above neither choose
	// among them nor count them. For a second subscription in the config, chosen by other rules.
	Separate []KeepTopSeparateOptions `json:"separate,omitempty"`
}

// KeepTopSeparateOptions is a separate keep top (KeepTopOptions.Separate). What it has no field for
// (batch, pinned, helpers, refresh) is as in the keep_top it is in. //H
type KeepTopSeparateOptions struct {
	// Outbounds are the tags of its outbounds; the ones that are not lazy are always in use. One in
	// two separate keep tops is of the first.
	Outbounds badoption.Listable[string] `json:"outbounds,omitempty"`
	// The others are as in KeepTopOptions, for these outbounds. With none of them set, all of the
	// outbounds are used.
	Count           int                        `json:"count,omitempty"`
	Answering       bool                       `json:"answering,omitempty"`
	Countries       badoption.Listable[string] `json:"countries,omitempty"`
	SameCountry     bool                       `json:"same_country,omitempty"`
	MaxDelay        badoption.Duration         `json:"max_delay,omitempty"`
	Quick           bool                       `json:"quick,omitempty"`
	FirstFound      bool                       `json:"first_found,omitempty"`
	FirstFoundCount int                        `json:"first_found_count,omitempty"`
}

// KeepTopGroupOptions is a group of keep top (KeepTopOptions.Groups). //H
type KeepTopGroupOptions struct {
	// Outbounds are the tags of the group's outbounds; the ones that are not lazy are always in
	// use, and the group keeps the count fastest of the others.
	Outbounds badoption.Listable[string] `json:"outbounds,omitempty"`
	// Count is how many of them to keep in use: 1 when 0.
	Count int `json:"count,omitempty"`
}
