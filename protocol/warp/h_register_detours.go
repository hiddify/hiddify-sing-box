package warp

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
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

// withWARPAPI calls register with each way to the WARP API until one works: first
// profile.detour, or without one a direct connection through the box's dialer (Go's own has no
// TLS fragment, interface binding or the box's DNS); then every other outbound and endpoint but
// self (registerWays). When none works, the error says why each failed: it said why the first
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
		direct, err := dialer.New(ctx, option.DialerOptions{}, true)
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
	for _, way := range registerWays(ctx, outbounds, self, profile.Detour) {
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
