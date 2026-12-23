package sstp

import (
	"net/netip"
	"reflect"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

// isPlainServer reports a server that listens without TLS, behind a proxy that ends it:
// "tls": {"enabled": false} and nothing else ("tls": {} reads the same). With any other TLS option,
// "enabled" was most likely forgotten, and the passwords must not go out in the clear because of that.
func isPlainServer(options *option.InboundTLSOptions) bool {
	return reflect.DeepEqual(*options, option.InboundTLSOptions{})
}

// warnPlainServer warns about a server without TLS that others than this host can reach. It is not
// refused: the proxy may run on another host or in another container.
func warnPlainServer(logger log.ContextLogger, options option.ListenOptions) {
	address := options.Listen.Build(netip.AddrFrom4([4]byte{127, 0, 0, 1})) // the default of the listener
	if !address.Unmap().IsLoopback() {
		logger.Warn("SSTP server without TLS listens on ", address, ", not on a loopback address: only the proxy that ends the TLS should reach it, or passwords can be read")
	}
}

func (s *ServerEndpoint) startTLS(scope *adapter.Scope) error {
	if s.tlsConfig == nil {
		return nil
	}
	err := s.tlsConfig.Start()
	if err != nil {
		return err
	}
	scope.Add(s.tlsConfig.Close)
	return nil
}
