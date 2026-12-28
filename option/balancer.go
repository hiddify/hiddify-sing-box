package option

import "github.com/sagernet/sing/common/json/badoption"

type BalancerOutboundOptions struct {
	Outbounds                 []string           `json:"outbounds"`
	Tolerance                 uint16             `json:"tolerance,omitempty"`       // lowest-delay: a member takes the selection when faster by more than this many ms (0 is 50) ...
	ToleranceRatio            float64            `json:"tolerance_ratio,omitempty"` // ... and by more than this share of the selected member's delay (0 is 0.1), whichever is larger
	InterruptExistConnections bool               `json:"interrupt_exist_connections,omitempty"`
	Strategy                  string             `json:"strategy,omitempty"`
	DelayAcceptableRatio      float64            `json:"delay_acceptable_ratio,omitempty"` // members within this times the fastest delay are used; 0 is 2
	TTL                       badoption.Duration `json:"ttl,omitempty"`
	MaxRetry                  int                `json:"max_retry,omitempty"` // consistent-hashing and sticky-sessions: buckets to try before a full search; consistent-hashing's 0 is 3 //H
	// pool strategy (as lx's round_robin): the number of slots, 3 when 0. A member outside the
	// pool takes a slot when faster by more than tolerance and tolerance_ratio, as for
	// lowest-delay; with tolerance unset the slots keep the first working members.
	Pool int `json:"pool,omitempty"` //H
	// pool and sticky-sessions: what a connection sticks by: process, domain, source_ip, dest_ip,
	// dest_port, or none. The pool's default is process and domain, sticky-sessions' source_ip
	// and domain.
	StickyHash badoption.Listable[string] `json:"sticky_hash,omitempty"` //H
	// lowest-delay: a member counts as delay + jitter_weight × its jitter, as the monitoring measures
	// it with measure_jitter; 0 ranks by delay alone. //H
	JitterWeight float64 `json:"jitter_weight,omitempty"` //H
	// a member counts as delay + transfer_weight × the time its transfer check took, in ms
	// (monitoring transfer_check): with the same sizes for every member, the one that moves them
	// fastest ranks first. A member without a measured time counts as the slowest measured
	// one; 0 ranks by delay. //H
	TransferWeight float64 `json:"transfer_weight,omitempty"` //H
	// a connection its member did not open within failover_delay, or failed to, is opened through
	// the next best member as well, and the first of them to open carries it; 0 is off: a
	// connection has its one member. //H
	FailoverDelay badoption.Duration `json:"failover_delay,omitempty"` //H
	// how many members a connection may be opened through with failover_delay, its own included; 3 when 0. //H
	FailoverMembers int `json:"failover_members,omitempty"` //H
	// a member that failed this many connections in a row that another member then carried, up to
	// the destination's answer, and then the test of the sites that failed, is invalid for
	// failover_rest (10m when 0): new connections go to the others, and its open ones stay. So is one
	// that lost this many of its last connections, four times as many, now and then. 0 is off. Needs
	// failover_delay. //H
	FailoverInvalidAfter int                `json:"failover_invalid_after,omitempty"` //H
	FailoverRest         badoption.Duration `json:"failover_rest,omitempty"`          //H
	// a site whose last site_failures connections through its member all failed (not opened, or
	// not answered) goes through the best other member for site_retry_after (10m when 0) from the last
	// failure; 0 is off: a site stays with its member while that one answers its tests. //H
	SiteFailures   int                `json:"site_failures,omitempty"`    //H
	SiteRetryAfter badoption.Duration `json:"site_retry_after,omitempty"` //H
}
