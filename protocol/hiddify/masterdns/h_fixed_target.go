package masterdns

import "strings"

// FixedTarget: in tcp mode the server forwards every connection to its fixed target and the
// destination is ignored; in socks5 mode it connects each one to its destination.
func (h *Outbound) FixedTarget() bool {
	return strings.EqualFold(strings.TrimSpace(h.options.Mode), "tcp")
}
