package edgescan

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
)

// The addresses of Cloudflare are anycast: which data center (colo, named by its airport's IATA code)
// one leads to depends on the network, and the ranges of WARP may lead to different ones
// (hiddify-app#3203: from Russia some lead to Moscow, where WARP is throttled, and others abroad). A
// handshake does not say which. The addresses serve HTTPS too, and cdn-cgi/trace there names it,
// without a tunnel; plain HTTP does not answer on all of them.

const (
	// coloFresh is how long an answer holds: routes change now and then.
	coloFresh = 10 * time.Minute
	// coloRetry is the same for a range that did not say.
	coloRetry = time.Minute
)

// ErrUnwantedColo is the error of a scan whose every answer came from a data center its options do not
// allow: the network and the noise let it through.
var ErrUnwantedColo = E.New("all from data centers that colos and exclude_colos leave out")

// ColoFilter keeps a scan to the data centers its options allow (colos, exclude_colos). It asks each
// range of addresses once: a route is announced for a /24 (IPv4) or a /48 (IPv6) at least. A nil
// filter allows all.
type ColoFilter struct {
	logger        logger.ContextLogger
	dialer        N.Dialer
	only, exclude map[string]bool
	urls          []string // TraceURLs

	access sync.Mutex
	ranges map[netip.Prefix]*coloAnswer
}

type coloAnswer struct {
	done chan struct{} // closed once colo and at are set
	colo string        // "" when the range did not say
	at   time.Time
}

// NewColoFilter is the filter of options, asking through dialer; nil when they allow every data center.
func NewColoFilter(logger logger.ContextLogger, dialer N.Dialer, options *option.WARPScannerOptions) *ColoFilter {
	if !options.FiltersColos() {
		return nil
	}
	set := func(colos []option.WARPScanColo) map[string]bool {
		names := make(map[string]bool)
		for _, colo := range colos {
			names[strings.ToUpper(string(colo))] = true
		}
		return names
	}
	return &ColoFilter{logger: logger, dialer: dialer, only: set(options.Colos), exclude: set(options.ExcludeColos), urls: TraceURLs, ranges: make(map[netip.Prefix]*coloAnswer)}
}

// Reset forgets the answers: on another network the same addresses lead elsewhere.
func (f *ColoFilter) Reset() {
	if f == nil {
		return
	}
	f.access.Lock()
	defer f.access.Unlock()
	f.ranges = make(map[netip.Prefix]*coloAnswer)
}

// Check fails when address leads to a data center the options do not allow. One that cannot be told is
// allowed, unless the options name the only ones to use.
func (f *ColoFilter) Check(ctx context.Context, address netip.Addr) error {
	if f == nil {
		return nil
	}
	answer := f.ask(ctx, address)
	select {
	case <-answer.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	return f.allow(answer.colo)
}

// Rejects reports whether address is known to lead to a data center the options do not allow, without
// asking.
func (f *ColoFilter) Rejects(address netip.Addr) bool {
	if f == nil {
		return false
	}
	f.access.Lock()
	answer := f.ranges[coloRange(address)]
	f.access.Unlock()
	return answer != nil && answer.fresh() && isDone(answer.done) && f.allow(answer.colo) != nil
}

func (f *ColoFilter) allow(colo string) error {
	switch {
	case colo == "" && len(f.only) > 0:
		return E.New("its data center is unknown")
	case colo != "" && (f.exclude[colo] || len(f.only) > 0 && !f.only[colo]):
		return E.New("it leads to the data center ", colo)
	}
	return nil
}

func isDone(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

// fresh reports whether the answer holds, or is still to come.
func (a *coloAnswer) fresh() bool {
	if !isDone(a.done) {
		return true
	}
	if a.colo == "" {
		return time.Since(a.at) < coloRetry
	}
	return time.Since(a.at) < coloFresh
}

func coloRange(address netip.Addr) netip.Prefix {
	address = address.Unmap()
	bits := 48
	if address.Is4() {
		bits = 24
	}
	prefix, _ := address.Prefix(bits)
	return prefix
}

// ask returns the answer of address' range, which may be still to come.
func (f *ColoFilter) ask(ctx context.Context, address netip.Addr) *coloAnswer {
	address = address.Unmap()
	prefix := coloRange(address)
	f.access.Lock()
	defer f.access.Unlock()
	if answer := f.ranges[prefix]; answer != nil && answer.fresh() {
		return answer
	}
	answer := &coloAnswer{done: make(chan struct{})}
	f.ranges[prefix] = answer
	go func() {
		// the answer is for every probe of the range, so it does not end with the one that asked
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), traceTimeout)
		defer cancel()
		defer close(answer.done)
		// not every address serves HTTPS; the first of the range does where another does not
		addresses := []netip.Addr{address}
		if first := prefix.Addr().Next(); first != address {
			addresses = append(addresses, first)
		}
		answer.colo = f.lookup(ctx, addresses)
		answer.at = time.Now()
		if answer.colo == "" {
			f.logger.DebugContext(ctx, "WARP scanner: the data center of ", prefix, " is unknown")
		} else {
			f.logger.DebugContext(ctx, "WARP scanner: ", prefix, " leads to the data center ", answer.colo)
		}
	}()
	return answer
}

// lookup asks addresses at once, each by the names of TraceURLs in turn; "" when none answers.
func (f *ColoFilter) lookup(ctx context.Context, addresses []netip.Addr) string {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	colos := make(chan string, len(addresses))
	for _, address := range addresses {
		go func() {
			for _, url := range f.urls {
				colo, err := f.trace(ctx, address, url)
				if err == nil {
					colos <- colo
					return
				}
				f.logger.TraceContext(ctx, "WARP scanner: data center of ", address, ": ", url, ": ", err)
			}
			colos <- ""
		}()
	}
	for range addresses {
		if colo := <-colos; colo != "" {
			return colo
		}
	}
	return ""
}

// trace asks address, in place of the server of url, for the data center it is in.
func (f *ColoFilter) trace(ctx context.Context, address netip.Addr, url string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, traceTimeout/2) // a name that is blocked leaves time for the next
	defer cancel()
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, server string) (net.Conn, error) {
			return f.dialer.DialContext(ctx, network, M.SocksaddrFrom(address, M.ParseSocksaddr(server).Port))
		},
		TLSClientConfig: &tls.Config{RootCAs: adapter.RootPoolFromContext(ctx), Time: ntp.TimeFuncFromContext(ctx)},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("trace: %s", response.Status)
	}
	scanner := bufio.NewScanner(io.LimitReader(response.Body, 4096))
	for scanner.Scan() {
		if colo, found := strings.CutPrefix(scanner.Text(), "colo="); found && colo != "" {
			return strings.ToUpper(colo), nil
		}
	}
	return "", fmt.Errorf("trace: no colo")
}
