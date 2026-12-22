package adapter

// DialObserver hears how the router's connections through an outbound go: err is nil when the
// destination (a host, without its port) answered through the outbound (its first byte came
// back), else why the connection failed: it could not be opened, or the outbound closed it before
// any answer while the app waited. An open alone is not reported: many proxies open at once,
// before their server has seen the request. The outbound monitoring implements it, to mark an
// outbound failed as soon as its connections fail (see option.FailureCheckOptions). It must not
// block: it is called on every connection.
type DialObserver interface {
	ObserveDial(outboundTag string, destination string, err error)
	// ObserveLookupFailure tells that a site's name could not be looked up through outboundTag (a
	// DNS server's detour, a group maybe), with why: no answer came back, as opposed to an answer
	// that the name does not exist. Through an outbound that carries nothing no name is ever
	// resolved, so the apps open no connection that could fail.
	ObserveLookupFailure(outboundTag string, name string, err error)
}
