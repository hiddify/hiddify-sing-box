package option

// H: TLSFragmentOptions is the dialer's tls_fragment, applied as a finalmask fragment mask, or with
// the sni method as an sni-fragment mask.
type TLSFragmentOptions struct {
	Enabled  bool   `json:"enabled,omitempty"`
	Size     string `json:"size,omitempty"`      // Fragment size in Bytes
	Sleep    string `json:"sleep,omitempty"`     // Time to sleep between sending the fragments in milliseconds
	Method   string `json:"method,omitempty"`    // What to fragment: the ClientHello ("tlsHello", default), only its part up to the end of the server name ("sni") or a range of packets ("range")
	Range    string `json:"range,omitempty"`     // Packets to fragment with the range method, such as "1-3"
	MaxDelay int32  `json:"max_delay,omitempty"` // Longest total of the sleeps with the sni method in milliseconds, 150 by default
}
