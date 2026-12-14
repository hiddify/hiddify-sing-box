package route

import (
	"context"
	"os"

	"github.com/sagernet/sing-box/common/settings"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// H: Wi-Fi state for rules a hot reload adds.

// hNewWIFIMonitor creates the Wi-Fi monitor a hot reload starts; tests replace it.
var hNewWIFIMonitor = settings.NewWIFIMonitor

// HReloadWIFIRules is called after a hot reload replaced the route or DNS rules. needWIFIState is
// computed when the manager is created, and the Wi-Fi monitor started in the post-start stage,
// so a `wifi_ssid` or `wifi_bssid` rule a hot reload adds never saw the network: the SSID stayed
// empty. When the new rules (or the rule-sets, see Initialize) need the Wi-Fi state and no
// monitor runs, it is started as at post-start, closed with the manager, and the state read once.
func (r *NetworkManager) HReloadWIFIRules(ctx context.Context, routeRules []option.Rule, dnsRules []option.DNSRule) {
	if !r.needWIFIState && !hasRule(routeRules, isWIFIRule) && !hasDNSRule(dnsRules, isWIFIDNSRule) {
		return
	}
	// with updateInterface, the only other user of wifiMonitor once started
	r.resetRunAccess.Lock()
	defer r.resetRunAccess.Unlock()
	r.needWIFIState = true
	usePlatformMonitor := r.platformInterface != nil && r.platformInterface.UsePlatformWIFIMonitor()
	if r.wifiMonitor == nil && !usePlatformMonitor {
		wifiMonitor, err := hNewWIFIMonitor(r.onWIFIStateChanged)
		if err != nil {
			if err != os.ErrInvalid {
				r.logger.Warn(E.Cause(err, "create WIFI monitor"))
			}
		} else if r.hAddToScope(wifiMonitor.Close) {
			r.wifiMonitor = wifiMonitor
			err = wifiMonitor.Start()
			if err != nil {
				r.logger.Warn(E.Cause(err, "start WIFI monitor"))
			}
		} else {
			return // not started (post-start starts it) or closed: the monitor was closed again
		}
	}
	r.UpdateWIFIState(ctx)
}
