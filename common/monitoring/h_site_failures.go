package monitoring

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// The failure check finds an outbound that carries nothing. One that carries everything but one
// site is no failure of it, yet an app whose site that is does not work: a group that keeps a site on
// its member, as the spreading strategies do, sent it there again at every try, 26 times in a row in
// hiddify-app #3052, while the site may well have been open through the next member. So the
// failures of each site through each outbound are counted, and a balancer with site_failures
// asks SiteFails where not to send it.

const (
	// siteFailureGap is the least time between two failures counted for one site: a page opens
	// several connections to a site at once, and a moment without network fails them all.
	siteFailureGap = time.Second
	// siteFailuresLimit bounds the pairs of outbound and site remembered: past it, all are forgotten
	// and counted again.
	siteFailuresLimit = 4096
)

type siteThrough struct {
	outboundTag string
	site        string
}

type siteFailure struct {
	count int
	last  time.Time
}

// siteFailures are the failures in a row of the sites that failed through an outbound.
type siteFailures struct {
	access sync.Mutex
	pairs  map[siteThrough]siteFailure
}

// observe counts a failed connection to site through outboundTag, or forgets its failures when the
// site answered (err is nil).
func (f *siteFailures) observe(outboundTag, site string, err error, now time.Time) {
	if outboundTag == "" || site == "" || err != nil && givenUp(err) {
		return
	}
	pair := siteThrough{outboundTag, site}
	f.access.Lock()
	defer f.access.Unlock()
	if err == nil {
		delete(f.pairs, pair)
		return
	}
	failure, counted := f.pairs[pair]
	if counted && now.Sub(failure.last) < siteFailureGap {
		return
	}
	if !counted && (f.pairs == nil || len(f.pairs) >= siteFailuresLimit) {
		f.pairs = make(map[siteThrough]siteFailure)
	}
	f.pairs[pair] = siteFailure{failure.count + 1, now}
}

func (f *siteFailures) fails(outboundTag, site string, failures int, within time.Duration, now time.Time) bool {
	pair := siteThrough{outboundTag, site}
	f.access.Lock()
	defer f.access.Unlock()
	failure, counted := f.pairs[pair]
	if counted && now.Sub(failure.last) >= within {
		delete(f.pairs, pair) // long enough ago: counted from the start
		return false
	}
	return failure.count >= failures
}

func (f *siteFailures) clear() {
	f.access.Lock()
	defer f.access.Unlock()
	f.pairs = nil
}

// SiteFails reports whether the last connections to site through the outbound, failures of them or
// more, all failed (see ObserveDial), the last of them within the time given.
func (m *OutboundMonitoring) SiteFails(outboundTag, site string, failures int, within time.Duration) bool {
	return m.siteFailures.fails(outboundTag, site, failures, within, time.Now())
}

// givenUp says whether a connection failed because the app or the router gave it up, not the
// outbound. Not E.IsClosedOrCanceled: it also takes timeouts and resets (ECONNRESET, EOF), the way
// a dead or blocked server fails.
func givenUp(err error) bool {
	return E.IsMulti(err, context.Canceled, net.ErrClosed, os.ErrClosed, io.ErrClosedPipe)
}
