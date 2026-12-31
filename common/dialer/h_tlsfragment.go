package dialer

import (
	"encoding/json"
	"strings"

	"github.com/sagernet/sing-box/hiddify/finalmask"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// H: the dialer's tls_fragment is kept for existing configs and applied as a finalmask fragment
// mask (Xray's fragment): size is the record length range, sleep the delay between records,
// method "tlsHello" (the default) fragments the ClientHello and "range" the packets in range.
// Method "sni" is the sni-fragment mask instead: the ClientHello in pieces of size up to the end of
// the server name, with sleeps of at most max_delay together.

// withTLSFragment returns finalMask with the mask for options in front, so it wraps the others
// and sees the bytes the TLS stack writes.
func withTLSFragment(finalMask *option.FinalMaskOptions, options option.TLSFragmentOptions, tcpFastOpen bool) (*option.FinalMaskOptions, error) {
	if mask := finalmask.RefusesFastOpen(finalMask); tcpFastOpen && mask != "" {
		return nil, E.New("the final mask ", mask, " is not compatible with TCP Fast Open: it needs a connection before the first write")
	}
	if !options.Enabled {
		return finalMask, nil
	}
	if tcpFastOpen {
		return nil, E.New("TLS Fragmentation is not compatible with TCP Fast Open, set `tcp_fast_open` to `false` in your outbound if you intend to enable TLS fragmentation.")
	}
	size := options.Size
	if size == "" {
		size = "1-10"
	}
	sleep := options.Sleep
	if sleep == "" {
		sleep = "0"
	}
	method := strings.ToLower(options.Method)
	if options.MaxDelay != 0 && method != "sni" {
		return nil, E.New("TLS fragment `max_delay` works only with the `sni` method")
	}
	maskType := "fragment"
	packets := "tlshello"
	switch method {
	case "", "tlshello":
	case "sni":
		maskType = finalmask.SNIFragmentType
	case "range":
		if options.Range == "" {
			return nil, E.New("TLS fragment `range` method needs a `range`, such as \"1-3\"")
		}
		packets = options.Range
	default:
		return nil, E.New("unknown TLS fragment `method`: ", options.Method)
	}
	mask := map[string]any{"length": size, "delay": sleep}
	if maskType == finalmask.SNIFragmentType {
		mask["maxDelay"] = options.MaxDelay
	} else {
		mask["packets"] = packets
	}
	settings, err := json.Marshal(mask)
	if err != nil {
		return nil, err
	}
	merged := option.FinalMaskOptions{}
	if finalMask != nil {
		merged = *finalMask
	}
	merged.TCP = append([]option.FinalMaskItem{{Type: maskType, Settings: settings}}, merged.TCP...)
	return &merged, nil
}
