package ipinfo

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// providers that currently return usable JSON without challenge pages / dead hosts.
var providers = []Provider{
	NewIpApiCoProvider(),
	NewIpApiProvider(),
	NewIpInfoIoProvider(),
	NewIpSbProvider(),
	NewIpWhoIsProvider(),
	NewCountryIsProvider(),
	NewMyIPioProvider(),
	NewIpLeakProvider(),
}

// fallbackProviders are tried when every provider above failed. The providers are tried from a
// random one, so a place in the list is no order; Cloudflare's trace endpoint is here, not
// above, because it answers only the address and the country: the JSON providers also give the
// network, which the app shows, so they come first, and the trace answers when they rate-limit
// (429) or time out on a busy network and the core would otherwise have no measurement at all.
var fallbackProviders = []Provider{
	NewCloudflareTraceProvider(),
	NewCountryIsProvider(),
	NewMyIPioProvider(),
}

func GetAllIPCheckerDomainsDomains() []string {
	var domains []string
	for _, provider := range providers {
		d, err := url.Parse(provider.GetName())
		if err == nil {
			if net.ParseIP(d.Hostname()) == nil {
				domains = append(domains, d.Hostname())
			}

		}
	}
	return domains
}

// Provider interface for all IP providers.
type Provider interface {
	GetIPInfo(ctx context.Context, dialer N.Dialer) (*IpInfo, uint16, error)
	GetName() string
}

// IpInfo stores the IP information from the API response.
type IpInfo struct {
	IP          string  `json:"ip"`
	CountryCode string  `json:"country_code"`
	Region      string  `json:"region,omitempty"`
	City        string  `json:"city,omitempty"`
	ASN         int     `json:"asn,omitempty"`
	Org         string  `json:"org,omitempty"`
	Latitude    float64 `json:"latitude,omitempty"`
	Longitude   float64 `json:"longitude,omitempty"`
	PostalCode  string  `json:"postal_code,omitempty"`
}

func (ip *IpInfo) String() string {
	return fmt.Sprintf("IP: %s, Country: %s, Region: %s, City: %s, ASN: %d, Org: %s, Latitude: %.6f, Longitude: %.6f, Postal Code: %s",
		ip.IP, ip.CountryCode, ip.Region, ip.City, ip.ASN, ip.Org, ip.Latitude, ip.Longitude, ip.PostalCode)
}

// BaseProvider struct to handle common logic (HTTP request).
type BaseProvider struct {
	URL       string
	UserAgent string
}

func (p *BaseProvider) GetName() string {
	return p.URL
}

// fetchData retrieves the JSON a provider answers with, from its URL, with a custom user agent
// and dialer.
func (p *BaseProvider) fetchData(ctx context.Context, detour N.Dialer) (map[string]interface{}, uint16, error) {
	body, t, err := p.fetchBody(ctx, detour)
	if err != nil {
		return nil, t, err
	}
	var jsonResponse map[string]interface{}
	if err = json.Unmarshal(body, &jsonResponse); err != nil {
		return nil, 65535, fmt.Errorf("failed to parse JSON from [%s]: %v", p.URL, err)
	}
	return jsonResponse, t, nil
}

// maxAnswer is the most that is read of an answer, which is less than 2 KB. The exit is a stranger's, who can answer in
// a provider's place over plain HTTP: one without an end would fill the memory, of which iOS gives the VPN 50 MB.
const maxAnswer = 64 << 10

// fetchBody is fetchData without the JSON step, for the providers that answer plain text.
func (p *BaseProvider) fetchBody(ctx context.Context, detour N.Dialer) ([]byte, uint16, error) {
	link := p.URL
	linkURL, err := url.Parse(link)
	if err != nil {
		return nil, 65535, err
	}
	hostname := linkURL.Hostname()
	port := linkURL.Port()
	if port == "" {
		switch linkURL.Scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}

	req, err := http.NewRequest(http.MethodGet, link, nil)
	if err != nil {
		return nil, 65535, err
	}
	userAgent := p.UserAgent // the providers are shared: tests of several outbounds fetch at once
	if userAgent == "" {
		userAgent = C.DefaultBrowserAgent
	}
	req.Header.Set("User-Agent", userAgent)
	start := time.Now()
	var client http.Client
	if detour != nil {
		instance, err := detour.DialContext(ctx, "tcp", M.ParseSocksaddrHostPortStr(hostname, port))
		if err != nil {
			return nil, 65535, err
		}
		defer instance.Close()
		if earlyConn, isEarlyConn := common.Cast[N.EarlyConn](instance); isEarlyConn && earlyConn.NeedHandshake() {
			start = time.Now()
		}

		client = http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					return instance, nil
				},
				TLSClientConfig: tlsConfig(ctx),
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	} else {
		client = http.Client{
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req.WithContext(ctx))
	if err != nil {
		return nil, 65535, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, 65535, fmt.Errorf("non-200 response from [%s]: %d", p.URL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return nil, 65535, fmt.Errorf("failed to read response from [%s]: %v", p.URL, err)
	}
	t := uint16(time.Since(start) / time.Millisecond)
	return body, t, nil
}

// GetIpInfo asks the providers one after another where the exit of detour is, until one answers.
// When customURL is non-empty (subscription `ipinfo-url`), that endpoint is
// tried first with the custom ipapi-compatible parser.
//
// ctx is the time of the whole lookup: each provider gets a share of it (tryTimeout), and the last
// share is kept for the fallback providers.
func GetIpInfo(logger log.Logger, ctx context.Context, detour N.Dialer, customURL ...string) (*IpInfo, uint16, error) {
	var lastErr error
	timeout := tryTimeout(ctx)
	ask := func(ctx context.Context, provider Provider) (*IpInfo, uint16, error) {
		tryCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		ipInfo, t, err := provider.GetIPInfo(tryCtx, detour)
		if err == nil && ipInfo.IP == "" { // some refuse with status 200 and an error in the answer
			err = fmt.Errorf("no ip in the answer of [%s]", provider.GetName())
		}
		return ipInfo, t, err
	}
	providersCtx := ctx
	if deadline, limited := ctx.Deadline(); limited {
		var cancel context.CancelFunc
		providersCtx, cancel = context.WithDeadline(ctx, deadline.Add(-timeout))
		defer cancel()
	}
	if len(customURL) > 0 {
		if u := strings.TrimSpace(customURL[0]); u != "" {
			p := NewCustomIpApiProvider(u)
			ipInfo, t, err := ask(providersCtx, p)
			if err == nil {
				return ipInfo, t, nil
			}
			logger.Info("custom ipinfo-url failed, falling back: ", p.GetName(), " ", err)
			lastErr = err
		}
	}
	startIndex := rand.Intn(len(providers))
	for i := 0; i < len(providers) && providersCtx.Err() == nil; i++ {
		provider := providers[(i+startIndex)%len(providers)]
		ipInfo, t, err := ask(providersCtx, provider)
		if err != nil {
			logger.Debug("Failed try ", i, " to get IP info: ", provider.GetName(), " ", err)
			lastErr = err
			continue
		}
		return ipInfo, t, nil
	}
	startIndex = rand.Intn(len(fallbackProviders))
	for i := 0; i < len(fallbackProviders) && ctx.Err() == nil; i++ {
		provider := fallbackProviders[(i+startIndex)%len(fallbackProviders)]
		ipInfo, t, err := ask(ctx, provider)
		if err != nil {
			logger.Debug("Failed fallback try ", i, " to get IP info: ", provider.GetName(), " ", err)
			lastErr = err
			continue
		}
		return ipInfo, t, nil
	}
	if lastErr == nil {
		lastErr = ctx.Err() // over before the first try
	}
	return nil, 65535, fmt.Errorf("unable to retrieve IP info: %w", lastErr)
}

// func init() {
// 	// Instantiate the providers.

// 	for _, provider := range providers {
// 		x, _, err := provider.GetIPInfo(context.Background(), nil)
// 		fmt.Printf("%s:   %++v\n%++v\n", provider, x, err)
// 	}
// 	// Get IP information.

// 	os.Exit(0)
// }
