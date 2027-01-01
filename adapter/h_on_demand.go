package adapter

import (
	"context"

	"github.com/sagernet/sing/service"
)

// OnDemandHolder decides which endpoints with on_demand are connected: those the routing may use now. A dial
// through another one fails, so what uses one without the routing, a URL test of a proxy that is not selected,
// holds it here. //H
type OnDemandHolder interface {
	// HoldOnDemand connects endpoint, and keeps it until release, as far as the device does not sleep.
	HoldOnDemand(endpoint OnDemandEndpoint) (release func())
}

// HoldOnDemand is OnDemandHolder.HoldOnDemand of the box for any outbound: nothing for one that is not an
// endpoint with on_demand.
func HoldOnDemand(ctx context.Context, outbound Outbound) (release func()) {
	endpoint, isEndpoint := outbound.(OnDemandEndpoint)
	if isEndpoint && endpoint.OnDemand() {
		if holder := service.FromContext[OnDemandHolder](ctx); holder != nil {
			return holder.HoldOnDemand(endpoint)
		}
	}
	return func() {}
}
