package v2raygrpclite

import (
	"net/http"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/http2client"
	"github.com/sagernet/sing/common"

	"github.com/xtls/xray-core/common/utils"
)

// hChromiumHeader has the user agent Xray's gRPC client sends. "te" and the content type are those of gRPC:
// servers refuse a request without them, and no browser sends "te". So a request is still one of gRPC to
// whoever reads its headers; it is the connection that is Chrome's, as its ClientHello says.
var hChromiumHeader = common.Must1(http2client.NewHeader(http.Header{
	"Content-Type": []string{"application/grpc"},
	"User-Agent":   []string{utils.ChromeUA},
	"TE":           []string{"trailers"},
}))

// hChromium makes the HTTP/2 connection look like Chrome's where the TLS around it does. grpc-go, which is
// used otherwise, can not: it has its own SETTINGS and order of the headers, and measures the link with PINGs
// that no browser sends.
//
// Such a client stands in for grpc-go's (inFull), so what the options do there is kept: the PINGs of
// idle_timeout are 10 seconds apart at least and stop while no stream is open, unless permit_without_stream is
// set, or a gRPC server closes the connection with "too_many_pings"; and a URL test counts the handshake.
func hChromium(config *http2client.Config, options option.V2RayGRPCOptions, tlsConfig tls.Config) (header http2client.Header, inFull bool) {
	if tlsConfig == nil || !tls.IsChromium(tlsConfig) {
		return defaultClientHeader, false
	}
	config.HChromium = true
	if options.ForceLite {
		return hChromiumHeader, false
	}
	if config.SendPingTimeout > 0 {
		config.SendPingTimeout = max(config.SendPingTimeout, 10*time.Second)
		config.HPingOnlyWithStreams = !options.PermitWithoutStream
	}
	return hChromiumHeader, true
}
