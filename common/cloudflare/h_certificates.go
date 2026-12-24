package cloudflare

import (
	"context"
	"crypto/tls"
	"net/http"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/ntp"
)

// withCertificateStore has the API's certificate checked with the certificates and the clock of the
// box of ctx, as its other TLS is. A box without a certificate store leaves the system's.
func withCertificateStore(ctx context.Context) CloudflareApiOption {
	return func(api *CloudflareApi) {
		roots := adapter.RootPoolFromContext(ctx)
		if roots == nil {
			return
		}
		transport, isTransport := api.client.Transport.(*http.Transport)
		if !isTransport {
			transport = http.DefaultTransport.(*http.Transport).Clone()
			api.client.Transport = transport
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, Time: ntp.TimeFuncFromContext(ctx)}
	}
}
