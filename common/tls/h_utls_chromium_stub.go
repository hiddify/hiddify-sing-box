//go:build !with_utls

package tls

// IsChromium returns false: this build has no uTLS.
func IsChromium(config Config) bool {
	return false
}
