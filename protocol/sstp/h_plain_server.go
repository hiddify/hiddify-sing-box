package sstp

import (
	"reflect"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
)

// isPlainServer reports a server that listens without TLS, behind a proxy that ends it:
// "tls": {"enabled": false} and nothing else. With any other TLS option, "enabled" was most
// likely forgotten, and the passwords must not go out in the clear because of that.
func isPlainServer(options *option.InboundTLSOptions) bool {
	return reflect.DeepEqual(*options, option.InboundTLSOptions{})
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
