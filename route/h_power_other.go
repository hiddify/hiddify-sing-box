//go:build !linux || android

package route

import "github.com/sagernet/sing-box/adapter"

// hStartPowerListener: Windows has its power listener upstream, Android and Apple platforms get
// sleep and wake from the platform; nothing to start here.
func (r *NetworkManager) hStartPowerListener(_ *adapter.Scope) {}
