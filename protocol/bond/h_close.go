//go:build with_bond

package bond

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

// Close closes the legs of a bond that was never started. Those of a started one are closed by its scope.
func (h *Outbound) Close() error {
	return closeUnstartedLegs(h.outbounds)
}

func closeUnstartedLegs(legs []adapter.Outbound) error {
	var err error
	for _, leg := range legs {
		err = E.Errors(err, common.Close(leg))
	}
	return err
}
