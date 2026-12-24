package clashapi

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type hContextOutbound struct {
	hFakeOutbound
	sawCore bool
}

func (o *hContextOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	o.sawCore = service.FromContext[adapter.NetworkManager](ctx) != nil
	return nil, errors.New("unsupported")
}

// A delay test runs in the core's context, or an HTTPS test loses its certificate store and clock.
func TestH_DelayTestRunsInCoreContext(t *testing.T) {
	env := newHTestEnv(t, nil)
	outbound := &hContextOutbound{hFakeOutbound: hFakeOutbound{tag: "direct"}}
	env.server.outbound = &hDelayOutboundManager{hFakeOutboundManager{direct: outbound}}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/delay?timeout=1000&url=https://example.com/", nil)
	getProxyDelay(env.server)(recorder, request.WithContext(context.WithValue(request.Context(), CtxKeyProxy, adapter.Outbound(outbound))))
	require.Equal(t, http.StatusServiceUnavailable, recorder.Code)
	require.True(t, outbound.sawCore)

	require.NotNil(t, env.server.httpServer.BaseContext)
	require.NotNil(t, service.FromContext[adapter.NetworkManager](env.server.httpServer.BaseContext(nil)), "group tests take the request's context")
}

type hDelayOutboundManager struct{ hFakeOutboundManager }

func (m *hDelayOutboundManager) Outbounds() []adapter.Outbound { return nil }

var _ N.Dialer = (*hContextOutbound)(nil)
