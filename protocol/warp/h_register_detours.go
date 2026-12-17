package warp

import (
	"context"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/monitoring"
	tf "github.com/sagernet/sing-box/common/tlsfragment"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// A device that cannot be registered over its own detour is registered through any outbound or
// endpoint that reaches the WARP API (withWARPAPI). With keep top most of the profile's proxies rest:
// lazy, closed, and put back to rest, which cuts a dial under way, whenever the pick changes. The
// ones that answer their ping are the likely ways in, so they are tried first, fastest first, and
// each one is held awake for its attempt (adapter.HeldLazy): created if it rests, never closed
// under the registration, and back to rest after it, as for any lazy outbound left idle.

// directWay names the first way when profile.detour is unset.
const directWay = "direct"

// sniFragmentWay names the second way: a direct connection whose ClientHello is split at the
// server name and into TLS records (sniFragmentDialer).
const sniFragmentWay = "direct-sni-fragment"

// sniFragmentFallbackDelay is the pause between the pieces when the system cannot tell that the
// last one was acknowledged, as for the tricks DNS of hiddify-core (#fragment=300).
const sniFragmentFallbackDelay = 300 * time.Millisecond

// newDirectDialer is the box's dialer for a direct connection; tests replace it.
var newDirectDialer = func(ctx context.Context) (N.Dialer, error) {
	return dialer.New(ctx, option.DialerOptions{}, true)
}

// sniFragmentDialer is the box's direct dialer with sing-box's own TLS fragment: the ClientHello
// is cut at the server name, each piece sent once the one before is acknowledged, and also cut
// into TLS records. It is the fragment that gets Cloudflare's DoH through (the tricks DNS of
// hiddify-core), and it does not depend on the user's fragment size and sleep, which the fragment
// outbound (profile.detour from hiddify-core) uses and which may not pass this network.
type sniFragmentDialer struct {
	N.Dialer
	// ctx is the registration's: a dial's own context may end once the connection is made, before
	// the ClientHello is written.
	ctx context.Context
}

func (sniFragmentDialer) Tag() string { return sniFragmentWay }

func (d sniFragmentDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil || N.NetworkName(network) != N.NetworkTCP {
		return conn, err
	}
	fragmentConn, err := tf.NewConn(conn, d.ctx, C.TLSFragmentRecord, sniFragmentFallbackDelay) //H: records, the method that keeps the old record cut (upstream has one method now)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return fragmentConn, nil
}

// withWARPAPI calls register with each way to the WARP API until one works: first
// profile.detour, or without one a direct connection through the box's dialer (Go's own has no
// TLS fragment, interface binding or the box's DNS); then a direct connection with the TLS
// fragment that splits the server name (sniFragmentDialer); then every other outbound and endpoint
// but self (registerWays). When none works, the error says why each failed: it said why the first
// one did, and nothing of the others.
func withWARPAPI(ctx context.Context, self string, profile *option.WARPProfile, register func(dialer N.Dialer) error) error {
	outbounds := service.FromContext[adapter.OutboundManager](ctx)
	if outbounds == nil { // no box to dial through
		return register(nil)
	}
	var (
		first    N.Dialer
		firstTag = profile.Detour
	)
	if profile.Detour != "" {
		outbound, found := outbounds.Outbound(profile.Detour)
		if !found {
			return E.New("outbound detour not found: ", profile.Detour)
		}
		first = outbound
	} else {
		direct, err := newDirectDialer(ctx)
		if err != nil {
			return err
		}
		first, firstTag = direct, directWay
	}
	var failures apiFailures
	err := registerThrough(first, register)
	if err == nil {
		return nil
	}
	failures.add(firstTag, err)
	var ways []apiWay
	if direct, err := newDirectDialer(ctx); err == nil {
		ways = append(ways, sniFragmentDialer{Dialer: direct, ctx: ctx})
	} else {
		failures.add(sniFragmentWay, err) // the outbounds may still get through
	}
	for _, outbound := range registerWays(ctx, outbounds, self, profile.Detour) {
		ways = append(ways, outbound)
	}
	for _, way := range ways {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		err = registerThrough(way, register)
		if err == nil {
			return nil
		}
		failures.add(way.Tag(), err)
	}
	return failures.err()
}

// apiWay is a way to the WARP API after the first, named in the error when it fails.
type apiWay interface {
	N.Dialer
	Tag() string
}

// registerWays are the outbounds and endpoints to register through after the first way: all but
// self and the first, in the order of registerDetours. A WARP endpoint without a tunnel, or one
// that goes through self, fails at once (notReady).
func registerWays(ctx context.Context, outbounds adapter.OutboundManager, self string, first string) []adapter.Outbound {
	all := slices.Clone(outbounds.Outbounds())
	if endpoints := service.FromContext[adapter.EndpointManager](ctx); endpoints != nil {
		for _, endpoint := range endpoints.Endpoints() {
			all = append(all, endpoint)
		}
	}
	seen := map[string]bool{self: true, first: true}
	ways := all[:0]
	for _, way := range all {
		if !seen[way.Tag()] {
			seen[way.Tag()] = true
			ways = append(ways, way)
		}
	}
	return registerDetours(ctx, ways)
}

// apiFailures are why the ways to the WARP API failed, in the order they were tried; ways that
// failed alike are named together.
type apiFailures struct {
	reasons []string
	ways    map[string][]string
	errs    []error
}

func (f *apiFailures) add(way string, err error) {
	var notReady *notReadyError
	if errors.As(err, &notReady) {
		// a WARP endpoint without a tunnel, or a group that dialed one: only what it is doing,
		// never its last attempt, which went through the other ways, the asking endpoint too.
		// The way's own words around it (the API request) are dropped with it.
		err = notReady.brief()
	}
	if f.ways == nil {
		f.ways = map[string][]string{}
	}
	reason := err.Error()
	if _, seen := f.ways[reason]; !seen {
		f.reasons = append(f.reasons, reason)
	}
	f.ways[reason] = append(f.ways[reason], way)
	f.errs = append(f.errs, err)
}

func (f *apiFailures) err() error {
	if len(f.errs) == 1 {
		return f.errs[0]
	}
	return &apiError{failures: f}
}

// apiError is a registration that no way got through: each reason with the ways that gave it.
type apiError struct {
	failures *apiFailures
}

func (e *apiError) Error() string {
	var message strings.Builder
	message.WriteString("no way reached the WARP API (")
	message.WriteString(strconv.Itoa(len(e.failures.errs)))
	message.WriteString(" tried): ")
	for i, reason := range e.failures.reasons {
		if i > 0 {
			message.WriteString("; ")
		}
		message.WriteString(strings.Join(e.failures.ways[reason], ", "))
		message.WriteString(": ")
		message.WriteString(reason)
	}
	return message.String()
}

func (e *apiError) Unwrap() []error {
	return e.failures.errs
}

// registerDetours are outbounds in the order to register through: the ones with a ping, by
// their delay, then the others in their own order.
func registerDetours(ctx context.Context, outbounds []adapter.Outbound) []adapter.Outbound {
	var histories map[string]*adapter.URLTestHistory
	if monitor := monitoring.Get(ctx); monitor != nil {
		histories = monitor.OutboundsHistory("") // every outbound, the ones that rest too
	}
	return byPing(outbounds, histories)
}

// byPing orders outbounds by their ping in histories: the ones with one first, the fastest
// first, then the others as they were.
func byPing(outbounds []adapter.Outbound, histories map[string]*adapter.URLTestHistory) []adapter.Outbound {
	if len(histories) == 0 {
		return outbounds
	}
	ping := func(outbound adapter.Outbound) uint16 {
		history := histories[outbound.Tag()]
		switch {
		case history == nil:
			return 0
		case history.Delay > 0:
			return history.Delay
		default:
			return history.LastGood // failed its last test, but answered before
		}
	}
	ordered := slices.Clone(outbounds)
	slices.SortStableFunc(ordered, func(a, b adapter.Outbound) int {
		pingA, pingB := ping(a), ping(b)
		switch {
		case pingA == pingB:
			return 0
		case pingA == 0:
			return 1
		case pingB == 0:
			return -1
		case pingA < pingB:
			return -1
		default:
			return 1
		}
	})
	return ordered
}

// registerThrough calls register with way, held awake meanwhile when it is a lazy outbound.
func registerThrough(way N.Dialer, register func(dialer N.Dialer) error) error {
	if lazy, isLazy := way.(adapter.HeldLazy); isLazy {
		_, release, err := lazy.Hold()
		if err != nil {
			return err
		}
		defer release()
	}
	return register(way)
}
