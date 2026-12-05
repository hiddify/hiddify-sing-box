package adapter

// FixedTargeter is an outbound whose server sends every connection to the one target it is set
// up for, whatever the destination of the dial: a DNSTT server, a MasterDNS server in tcp mode.
// It carries only what speaks to that target, usually a SOCKS or SSH outbound in front of it with
// detour, so a URL test through it alone reaches that target, not the test address.
type FixedTargeter interface {
	FixedTarget() bool
}

// HasFixedTarget reports whether outbound sends every connection to one fixed target.
func HasFixedTarget(outbound Outbound) bool {
	targeter, ok := outbound.(FixedTargeter)
	return ok && targeter.FixedTarget()
}
