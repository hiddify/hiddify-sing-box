//go:build windows

package desktop

// SystemCertificates is the Hiddify addition to adapter.PlatformInterface.
// Windows has no host-provided anchors to hand over: the certificate store
// falls back to the Windows system pool (x509.SystemCertPool).
func (p *WindowsPlatform) SystemCertificates() []string {
	return nil
}
