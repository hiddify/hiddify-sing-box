//go:build with_utls

package tls

// UTLSHelloID returns the client and version of the uTLS fingerprint of config, REALITY's too, for
// code that has to go with it (Xray's TLS in XDRIVE, the HTTP/2 of XHTTP); ok is false without uTLS.
func UTLSHelloID(config Config) (client string, version string, ok bool) {
	if reality, isReality := config.(*RealityClientConfig); isReality {
		config = reality.uClient
	}
	utlsConfig, isUTLS := config.(*UTLSClientConfig)
	if !isUTLS {
		return "", "", false
	}
	return utlsConfig.id.Client, utlsConfig.id.Version, true
}
