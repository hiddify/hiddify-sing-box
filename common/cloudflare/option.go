package cloudflare

import (
	"context"
	"net"
	"net/http"
)

type CloudflareApiOption func(api *CloudflareApi)

func WithDialContext(dialContext func(ctx context.Context, network, addr string) (net.Conn, error)) CloudflareApiOption {
	return func(api *CloudflareApi) {
		api.client.Transport = &http.Transport{
			DialContext: dialContext,
			// H: each question gets an API and a transport of its own, so nothing would use the connection
			// again: it stayed open until the server closed it, over a hundred while WARP registers
			DisableKeepAlives: true,
		}
	}
}
