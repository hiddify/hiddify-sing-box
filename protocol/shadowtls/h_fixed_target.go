package shadowtls

// FixedTarget: a ShadowTLS server hands every connection to the one service behind it, usually
// Shadowsocks; the destination of the dial is ignored. A URL test through the outbound alone gets
// EOF from that service however well both work.
func (h *Outbound) FixedTarget() bool {
	return true
}
