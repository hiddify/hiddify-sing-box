package psiphon

import (
	"time"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"
	"github.com/sagernet/sing-box/option"
)

// The tunnel core keeps the server of the last tunnel in its data store and tries it first at
// the next start (server affinity), but gives it only a short head start (1s) before the other
// servers race it; the first tunnel up wins. Behind a detour, or on a slow network, the last
// server rarely comes up in time, so each start ends on another server: another exit IP.
// server_affinity_grace_period makes the head start longer, so the exit IP stays the same while
// the last server still answers; when it does not, the start is that much slower. A change of
// egress region drops the affinity (the tunnel core's rule), and server tactics may still set
// their own head start over this one.

// applyServerAffinity sets the tunnel core's affinity head start from server_affinity_grace_period;
// zero keeps what the config has, or the tunnel core's default.
func applyServerAffinity(config *psiphon.Config, options option.PsiphonOutboundOptions) {
	grace := time.Duration(options.ServerAffinityGracePeriod)
	if grace <= 0 {
		return
	}
	milliseconds := int(grace / time.Millisecond)
	config.EstablishTunnelServerAffinityGracePeriodMilliseconds = &milliseconds
}
