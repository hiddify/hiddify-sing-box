package adapter

import (
	"time"

	"github.com/sagernet/sing-box/hiddify/sunset"
)

// SunsetReporter is an outbound manager that knows, for each outbound, which compatibility paths
// (sunset.Change) it takes. //H
type SunsetReporter interface {
	// SunsetWarnings returns the changes whose old way the outbound tagged tag takes now and whose
	// warning has started at now; nil for a group, an outbound that takes none or a tag it does
	// not know.
	SunsetWarnings(tag string, now time.Time) []*sunset.Change
}

// SunsetWarnings returns the changes the outbound tagged tag relies on and warns of at now (see
// SunsetReporter).
func SunsetWarnings(manager OutboundManager, tag string, now time.Time) []*sunset.Change {
	if reporter, ok := manager.(SunsetReporter); ok {
		return reporter.SunsetWarnings(tag, now)
	}
	return nil
}
