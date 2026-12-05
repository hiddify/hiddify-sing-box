// Package sunset keeps a compatibility path for a while, then retires it on a date.
//
// When an update breaks servers that have not caught up yet (an old Xray that does not answer a
// new handshake, a panel that writes an option the old way), the client may keep the old way for
// them as a Change with three dates:
//
//   - Since: the change ships; the old way works silently where it is needed.
//   - WarnFrom: the app warns the users of a server that still needs the old way that the server
//     needs an upgrade, and names RemoveAt.
//   - RemoveAt: the old way is off. Clients that were not updated retire it too: the date is in
//     the binary, so the code can be deleted in a later release at leisure.
//
// A component that takes the old way for an outbound calls Watch with the outbound's context and
// a probe that says whether it relies on the old way now. The outbound manager gives each outbound
// a Subject in its context and asks it, for the app, which changes the outbound relies on.
package sunset

import (
	"context"
	"slices"
	"sync"
	"time"
)

// Change is a compatibility path kept until RemoveAt.
type Change struct {
	// ID names the change to the app, which words the warning (snake_case, never reused).
	ID       string
	Since    time.Time
	WarnFrom time.Time
	RemoveAt time.Time
}

// Enabled reports whether the old way may still be taken at now.
func (c *Change) Enabled(now time.Time) bool {
	return now.Before(c.RemoveAt)
}

// Warns reports whether users of a server that needs the old way are told so at now. The warning
// stays after RemoveAt, where it explains why the server stopped working.
func (c *Change) Warns(now time.Time) bool {
	return !now.Before(c.WarnFrom)
}

func date(year int, month time.Month, day int) time.Time {
	return time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
}

// The changes. Add one here, with its dates, and list it in Changes; delete it, and the code that
// takes its old way, once RemoveAt has passed in every supported release.
var (
	// RealityClassicalKeyShare: a REALITY outbound without a key_share is "auto", so a server that
	// does not answer the hybrid post-quantum ClientHello (an Xray older than 26.6, or a network
	// that drops the two-segment ClientHello) is tried once with the classical one.
	// hiddify/hiddify-app#2456.
	RealityClassicalKeyShare = &Change{
		ID:       "reality_classical_key_share",
		Since:    date(2026, time.December, 5),
		WarnFrom: date(2027, time.February, 5),
		RemoveAt: date(2027, time.March, 15),
	}
)

// Changes lists every change, for tests and documentation.
var Changes = []*Change{RealityClassicalKeyShare}

type probe struct {
	change *Change
	uses   func() bool
}

// Subject collects the probes of one outbound.
type Subject struct {
	access sync.Mutex
	probes []probe
}

func NewSubject() *Subject {
	return &Subject{}
}

type subjectKey struct{}

// ContextWithSubject returns ctx carrying subject, for the components the outbound creates.
func ContextWithSubject(ctx context.Context, subject *Subject) context.Context {
	return context.WithValue(ctx, subjectKey{}, subject)
}

// Watch records that the outbound of ctx may take change's old way, and uses says whether it does
// now. Without a Subject in ctx (a test, a component made outside an outbound) it does nothing.
func Watch(ctx context.Context, change *Change, uses func() bool) {
	subject, _ := ctx.Value(subjectKey{}).(*Subject)
	if subject == nil || change == nil || uses == nil {
		return
	}
	subject.access.Lock()
	subject.probes = append(subject.probes, probe{change, uses})
	subject.access.Unlock()
}

// Using returns the changes whose old way the subject takes now, each once, in the order of
// their first Watch. A nil subject takes none.
func (s *Subject) Using() []*Change {
	if s == nil {
		return nil
	}
	s.access.Lock()
	probes := slices.Clone(s.probes)
	s.access.Unlock()
	var changes []*Change
	for _, p := range probes {
		if !slices.Contains(changes, p.change) && p.uses() {
			changes = append(changes, p.change)
		}
	}
	return changes
}

// Warnings returns the changes of Using whose warning has started at now.
func (s *Subject) Warnings(now time.Time) []*Change {
	return slices.DeleteFunc(s.Using(), func(change *Change) bool {
		return !change.Warns(now)
	})
}
