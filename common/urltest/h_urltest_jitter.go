package urltest

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
)

// JitterSamples is how many round trips URLTestJitter times, after the one that opens the
// connection: four differences between consecutive round trips.
const JitterSamples = 5

// URLTestJitter opens one connection to link through detour and sends HEAD requests over it,
// one after the other, JitterSamples times after the first: how much their round trips vary is
// what a game or a call feels, the delay of a single test does not show it. The first request
// carries the TLS handshake and is not timed. It returns the mean difference between consecutive
// round trips, in milliseconds; at least two timed round trips are needed.
func URLTestJitter(ctx context.Context, link string, detour N.Dialer) (uint16, error) {
	if detour == nil {
		return 0, E.New("urltest dialer is nil")
	}
	if link == "" {
		link = "https://www.gstatic.com/generate_204"
	}
	linkURL, err := url.Parse(link)
	if err != nil {
		return 0, err
	}
	port := linkURL.Port()
	if port == "" {
		switch linkURL.Scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	instance, err := detour.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPortStr(linkURL.Hostname(), port))
	if err != nil {
		return 0, err
	}
	defer instance.Close()
	var dialed atomic.Bool // the transport dials from its own goroutines
	client := http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if dialed.Swap(true) { // the server closed the first connection: the round trips are not comparable
					return nil, E.New("the test server did not keep the connection open")
				}
				return instance, nil
			},
			TLSClientConfig: &tls.Config{
				Time:    ntp.TimeFuncFromContext(ctx),
				RootCAs: adapter.RootPoolFromContext(ctx),
			},
			MaxIdleConnsPerHost: 1,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: C.TCPTimeout,
	}
	defer client.CloseIdleConnections()
	roundTrips := make([]time.Duration, 0, JitterSamples)
	for i := 0; i <= JitterSamples; i++ {
		request, err := http.NewRequestWithContext(ctx, http.MethodHead, link, nil)
		if err != nil {
			return 0, err
		}
		start := time.Now()
		response, err := client.Do(request)
		if err != nil {
			break
		}
		response.Body.Close()
		if i > 0 {
			roundTrips = append(roundTrips, time.Since(start))
		}
	}
	if len(roundTrips) < 2 {
		return 0, E.New("too few round trips to measure jitter: ", len(roundTrips))
	}
	return Jitter(roundTrips), nil
}

// Jitter is the mean absolute difference between consecutive round trips, in milliseconds,
// as RFC 3550 counts it without its smoothing: 0 for fewer than two.
func Jitter(roundTrips []time.Duration) uint16 {
	if len(roundTrips) < 2 {
		return 0
	}
	var total time.Duration
	for i := 1; i < len(roundTrips); i++ {
		difference := roundTrips[i] - roundTrips[i-1]
		if difference < 0 {
			difference = -difference
		}
		total += difference
	}
	mean := total / time.Duration(len(roundTrips)-1) / time.Millisecond
	if mean > 65534 {
		return 65534
	}
	return uint16(mean)
}
