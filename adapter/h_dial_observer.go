package adapter

// DialObserver hears how the router's connections through an outbound open: err is nil when the
// outbound opened the connection to destination (a host, without its port), else why it could
// not. The outbound monitoring implements it, to test an outbound again as soon as its
// connections fail (see option.FailureCheckOptions). It must not block: it is called on every
// connection.
type DialObserver interface {
	ObserveDial(outboundTag string, destination string, err error)
}
