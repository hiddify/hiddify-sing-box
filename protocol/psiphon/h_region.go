package psiphon

import (
	"fmt"
	"slices"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
)

// The tunnel core takes only the servers whose region is the egress region, compared byte for
// byte with the server entries' upper-case codes: "de", "Germany" or "auto" matched no server, and
// Psiphon searched until it gave up, without a word. The code is upper-cased, and anything but two
// letters fails at load (Aether passes on only a real country code).

// egressRegion returns region as the tunnel core compares it: two upper-case letters, or empty.
func egressRegion(region string) (string, error) {
	region = strings.ToUpper(strings.TrimSpace(region))
	if region == "" {
		return "", nil
	}
	if len(region) != 2 || region[0] < 'A' || region[0] > 'Z' || region[1] < 'A' || region[1] > 'Z' {
		return "", E.New("psiphon: egress_region ", region, " is not a two-letter country code such as DE; leave it empty for any region")
	}
	return region, nil
}

// regionsOffered warns when the core's AvailableEgressRegions notice, the regions of the servers
// it knows for the protocols it tries, leaves out the egress region: the core's own advice is to
// tell the user, as no tunnel comes up there until a server list brings one. An empty list (no
// server known yet, a first start) says nothing. Next to other Psiphon outbounds the notice may be
// another's, with other protocols, and is not used.
func (p *Psiphon) regionsOffered(event NoticeEvent) {
	region := p.config.EgressRegion
	if region == "" || noticeListeners() > 1 {
		return
	}
	if warning := regionWarning(region, noticeStrings(event.Data, "regions")); warning != "" {
		p.logger.Warn(warning)
	}
}

// regionWarning is the warning for region when the core offers regions: empty when it is among them,
// or when the list is empty.
func regionWarning(region string, regions []string) string {
	if len(regions) == 0 || slices.Contains(regions, region) {
		return ""
	}
	return "psiphon: no known server leaves from " + region + " with the protocols tried; regions on offer: " + strings.Join(regions, " ")
}

// noticeStrings returns the list of strings under key in a notice's data.
func noticeStrings(data map[string]interface{}, key string) []string {
	values, _ := data[key].([]interface{})
	var list []string
	for _, value := range values {
		list = append(list, fmt.Sprint(value))
	}
	return list
}
