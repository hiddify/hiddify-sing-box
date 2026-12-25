package oomkiller

import (
	"sync"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/memory"
)

// NetworkExtensionMemoryLimit is how much iOS allows the VPN's process: what it holds and what iOS says is
// left. It was a constant, 50 MB, which is the limit of the versions known today and was 15 MB before iOS 15.
var NetworkExtensionMemoryLimit = sync.OnceValue(func() uint64 {
	if !C.IsIos || !memory.AvailableAvailable() {
		return DefaultAppleNetworkExtensionMemoryLimit
	}
	return extensionLimit(memory.Total(), memory.Available())
})

// extensionLimit keeps the constant for an answer that can not be the limit of a VPN: none, or that of an app
// or of a process with a debugger, which may have gigabytes.
func extensionLimit(used, left uint64) uint64 {
	const (
		megabyte = 1 << 20
		least    = 15 * megabyte
		most     = 256 * megabyte
	)
	limit := (used + left + megabyte/2) / megabyte * megabyte
	if left == 0 || limit < least || limit > most {
		return DefaultAppleNetworkExtensionMemoryLimit
	}
	return limit
}
