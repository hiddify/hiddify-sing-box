package adapter

// A VPN server may ask the user for more than the user name and password of the config: a one-time
// code, a group, a choice. The client then waits with the login open, as a new one would send
// another code, and the app answers the form (VPNAuthResponder). //H

// AuthForwarder is an outbound that stands for another, such as a lazy one: AuthEndpoint is the
// real one, held until release; nil when there is none now, or it never asks.
type AuthForwarder interface {
	AuthEndpoint() (endpoint VPNAuthResponder, release func())
}

// HoldAuthEndpoint is the endpoint behind outbound that can ask the user, held until release; nil
// when there is none.
func HoldAuthEndpoint(outbound any) (VPNAuthResponder, func()) {
	switch outbound := outbound.(type) {
	case AuthForwarder:
		return outbound.AuthEndpoint()
	case VPNAuthResponder:
		return outbound, func() {}
	}
	return nil, func() {}
}

// PendingAuthChallenge is what the server of outbound waits for from the user, nil when nothing.
func PendingAuthChallenge(outbound any) *VPNAuthChallenge {
	endpoint, release := HoldAuthEndpoint(outbound)
	defer release()
	if endpoint == nil {
		return nil
	}
	return endpoint.VPNStatus().AuthChallenge
}

// authListeners hear when a server asks the user for something, or no longer does.
var authListeners changeListeners

// SubscribeAuthChallenge returns a channel that receives when an outbound's pending challenge
// changes, and the function that ends the subscription. Changes close together are one receive.
func SubscribeAuthChallenge() (<-chan struct{}, func()) {
	return authListeners.subscribe()
}

// AuthChallengeChanged tells the listeners that an outbound's pending challenge changed.
func AuthChallengeChanged() {
	authListeners.notify()
}
