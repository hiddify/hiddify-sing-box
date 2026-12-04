package monitoring

import "github.com/sagernet/sing-box/hiddify/ipinfo"

// Many profiles name their proxies after the country they exit in, with its flag:
// "🇺🇸 128 - Hysteria2/QUIC - 13337". Until the IP lookup of this run answers, a proxy with no IP
// info of its own takes the flag's country as cached IP info, so the app shows where it is from
// the start. The lookup replaces it, as it replaces IP info cached from an earlier run.

const (
	regionalIndicatorA = 0x1F1E6
	regionalIndicatorZ = 0x1F1FF
)

// regionFromName returns the country code of the first flag in name, "" when it has none. A flag
// is two regional indicator symbols, one for each letter of the code.
func regionFromName(name string) string {
	var first rune
	for _, r := range name {
		if r < regionalIndicatorA || r > regionalIndicatorZ {
			first = 0
			continue
		}
		if first == 0 {
			first = r
			continue
		}
		return string([]rune{'A' + first - regionalIndicatorA, 'A' + r - regionalIndicatorA})
	}
	return ""
}

// fillRegionFromName gives an outbound without IP info the country of the flag in its tag, as IP
// info cached from an earlier run. The caller holds state.mu.
func (state *outboundState) fillRegionFromName(tag string) {
	if state.history.IpInfo != nil {
		return
	}
	if region := regionFromName(tag); region != "" {
		state.history.IpInfo = &ipinfo.IpInfo{CountryCode: region}
		state.history.IpInfoFromCache = true
	}
}
