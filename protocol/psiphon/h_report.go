package psiphon

import (
	"strings"
	"sync"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"
)

// describeConfig says what the tunnel core gets from the final config, the one it runs with: its
// protocols, whether its tactics are on, its own CDN scan, and the region. A config of the user's
// own can set any of them, so this is read from the result and not from what the outbound chose
// (Aether eef37a8: its log said tactics were off where a config turned them back on).
func describeConfig(config *psiphon.Config) string {
	var parts []string
	if len(config.LimitTunnelProtocols) > 0 {
		parts = append(parts, "protocols "+strings.Join(config.LimitTunnelProtocols, ","))
	} else {
		parts = append(parts, "every protocol")
	}
	if config.DisableTactics {
		parts = append(parts, "tactics off")
	} else {
		parts = append(parts, "tactics on")
	}
	if config.FrontedMeekCDNScanUseBuiltInSpec {
		scan := "CDN scan on"
		if len(config.FrontedMeekCDNScanBuiltInSets) > 0 {
			scan += " (" + strings.Join(config.FrontedMeekCDNScanBuiltInSets, ",") + ")"
		}
		parts = append(parts, scan)
	} else {
		parts = append(parts, "CDN scan off")
	}
	if config.EgressRegion != "" {
		parts = append(parts, "region "+config.EgressRegion)
	} else {
		parts = append(parts, "any region")
	}
	return strings.Join(parts, "; ")
}

// An attempt of the tunnel core that ends without a tunnel was reported as "the controller stopped
// before it connected", whatever stopped it. Its warning and error notices say why (a blocked
// server list, every dial timing out, a region without servers): the first two and the last of
// them go with the error, as Aether reports the first lines and the last of a Psiphon that exits
// early (97a323a).

const (
	trailFirst = 2
	// trailWidth is the most characters kept of one notice
	trailWidth = 240
)

// noticeDiagnostics follows the notices that explain an attempt: the regions on offer, and the
// warnings and errors, kept only when this instance is alone (the notices do not say whose they
// are).
func (p *Psiphon) noticeDiagnostics(event NoticeEvent) {
	switch event.Type {
	case "AvailableEgressRegions":
		p.regionsOffered(event)
	case "Warning", "Error":
		if noticeListeners() == 1 {
			p.trail.note(event)
		}
	}
}

// noticeTrail keeps the first and last warning or error notices of an attempt.
type noticeTrail struct {
	access sync.Mutex
	first  []string
	last   string
}

func (t *noticeTrail) reset() {
	t.access.Lock()
	t.first, t.last = nil, ""
	t.access.Unlock()
}

// note keeps the message of event when it is a warning or an error.
func (t *noticeTrail) note(event NoticeEvent) {
	if event.Type != "Warning" && event.Type != "Error" {
		return
	}
	message, _ := event.Data["message"].(string)
	message = strings.TrimSpace(message)
	if message == "" {
		return
	}
	if runes := []rune(message); len(runes) > trailWidth {
		message = string(runes[:trailWidth])
	}
	t.access.Lock()
	defer t.access.Unlock()
	if len(t.first) < trailFirst {
		t.first = append(t.first, message)
	} else {
		t.last = message
	}
}

// detail is ": " and the notices kept, or empty without any.
func (t *noticeTrail) detail() string {
	t.access.Lock()
	defer t.access.Unlock()
	lines := append([]string{}, t.first...)
	if t.last != "" {
		lines = append(lines, t.last)
	}
	if len(lines) == 0 {
		return ""
	}
	return ": " + strings.Join(lines, " | ")
}
