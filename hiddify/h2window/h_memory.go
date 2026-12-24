package h2window

import (
	"runtime"

	"github.com/sagernet/sing/common/memory"

	"github.com/hiddify/dynbuf"
)

// smallDevice is the memory of a device, or of its container, where windows are held back.
const smallDevice = 512 << 20

// dynbuf knows Linux and Android by itself. sing knows macOS and Windows too, and the limit of the cgroup a
// service runs in.
func init() {
	dynbuf.Shared.SetSource(func() (free uint64, known bool) {
		if !memory.AvailableAvailable() {
			return 0, false
		}
		return memory.Available(), true
	})
}

// onSmallDevice says whether memory is short by the kind of device: iOS's VPN process, a router.
func onSmallDevice() bool {
	return runtime.GOOS == "ios" || memory.LimitAvailable() && memory.Limit() <= smallDevice
}
