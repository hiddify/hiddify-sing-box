package warp

import (
	"context"

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/hiddify/edgescan"
	"github.com/sagernet/sing-box/hiddify/warpscan"
)

// colos is the filter of the scanner's colos and exclude_colos, nil when every data center will do. It
// is kept for all the starts of the endpoint.
func (w *WARPEndpoint) colos() *edgescan.ColoFilter {
	w.coloOnce.Do(func() {
		if !w.scannerEnabled() || !w.options.Scanner.FiltersColos() {
			return
		}
		coloDialer, err := dialer.NewWithOptions(dialer.Options{Context: w.ctx, Options: w.options.DialerOptions, ResolverOnDetour: true})
		if err != nil {
			w.logger.ErrorContext(w.ctx, "WARP scanner: colos: ", err)
			return
		}
		w.coloKept = edgescan.NewColoFilter(w.logger, coloDialer, w.options.Scanner)
	})
	return w.coloKept
}

// masqueUnwanted reports whether MASQUE leads to a data center the scanner's options leave out. Its
// servers are in one range of addresses, so there is no other endpoint to look for, while WireGuard has
// many: auto mode then takes MASQUE only when no other tunnel connects.
func (w *WARPEndpoint) masqueUnwanted(ctx context.Context) bool {
	if !masqueIncluded || w.colos() == nil {
		return false
	}
	useIPv6 := w.options.MASQUE != nil && w.options.MASQUE.UseIPv6
	for _, prefix := range warpscan.MASQUEQUICCIDRs {
		if prefix.Addr().Is6() != useIPv6 {
			continue
		}
		err := w.colos().Check(ctx, prefix.Addr())
		if err != nil && ctx.Err() == nil {
			w.logger.InfoContext(w.ctx, "WARP auto mode: MASQUE is the last resort: ", err)
			return true
		}
		return false
	}
	return false
}
