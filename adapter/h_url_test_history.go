package adapter

import (
	"encoding/json"

	"github.com/sagernet/sing-box/hiddify/ipinfo"
	"github.com/sagernet/sing-box/hiddify/redact"
)

// MarshalJSON writes the history for the Clash API and the cache file. While an encrypted config runs,
// neither may tell its servers: they are hidden in the error, and of a server's IP info only the country
// and the network are kept.
func (h URLTestHistory) MarshalJSON() ([]byte, error) {
	type plain URLTestHistory
	if redact.Active() {
		h.Error = redact.String(h.Error)
		if info := h.ServerIpInfo; info != nil {
			h.ServerIpInfo = &ipinfo.IpInfo{CountryCode: info.CountryCode, ASN: info.ASN, Org: info.Org}
		}
	}
	return json.Marshal(plain(h))
}
