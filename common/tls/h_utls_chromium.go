//go:build with_utls

package tls

// IsChromium says whether the ClientHello of config is that of Chrome or of a browser made from it, for
// code that has to look the same inside the TLS.
func IsChromium(config Config) bool {
	for {
		switch it := config.(type) {
		case *UTLSClientConfig:
			switch it.id.Client {
			case "Chrome", "Edge", "360Browser", "QQBrowser":
				return true
			}
			return false
		case *RealityClientConfig:
			config = it.uClient
		case *KTLSClientConfig:
			config = it.Config
		case *ECHClientConfig:
			config = it.ECHCapableConfig
		default:
			return false
		}
	}
}
