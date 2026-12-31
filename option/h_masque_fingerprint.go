package option

import "strings"

// TLSFingerprint is the browser whose ClientHello the HTTP/2 connections send: that of the utls block, or fingerprint,
// its name in Xray. It is empty for the one of Go.
func (o MASQUEOutboundTLSOptions) TLSFingerprint() string {
	fingerprint := o.Fingerprint
	if o.UTLS != nil && o.UTLS.Enabled {
		if fingerprint = o.UTLS.Fingerprint; fingerprint == "" {
			fingerprint = "chrome"
		}
	}
	if strings.EqualFold(fingerprint, UTLSFingerprintUnsafe) {
		return ""
	}
	return fingerprint
}
