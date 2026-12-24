package tunnel

import (
	"context"
	"errors"
	"sync"

	"github.com/sagernet/sing/common/logger"
)

// Joiner is one platform's part of a call that joins and, when the call drops, joins again.
type Joiner interface {
	// RunWithParams joins the call and returns when it is closed or gives up.
	RunWithParams(params string)
	MarkConfigAcked()
	Close()
}

// errJoinerEnded is what a joiner that stopped before it had a tunnel leaves.
var errJoinerEnded = errors.New("the call could not be joined, see the error above")

// RunJoiner runs joiner and returns the bridge to dial through once its first tunnel is up.
// setOnConnected sets the joiner's callback for a new tunnel. The tunnel of every later join
// replaces the one before it in the same bridge. When the joiner gives up, its bridge closes,
// and RunJoiner fails if there was none yet, so the caller can connect again.
func RunJoiner(ctx context.Context, joiner Joiner, params string, setOnConnected func(func(DataTunnel)), logger logger.ContextLogger) (*RelayBridge, func(), error) {
	var (
		access sync.Mutex
		bridge *RelayBridge
	)
	connected := make(chan struct{})
	setOnConnected(func(tun DataTunnel) {
		access.Lock()
		defer access.Unlock()
		if bridge != nil {
			bridge.SwapTunnel(tun)
			return
		}
		bridge = NewJoinerBridge(tun, logger)
		bridge.SetOnConfigAck(joiner.MarkConfigAcked)
		bridge.MarkReady()
		close(connected)
	})
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		joiner.RunWithParams(params)
		access.Lock()
		defer access.Unlock()
		if bridge != nil {
			bridge.Close()
		}
	}()
	select {
	case <-connected:
		return bridge, joiner.Close, nil
	case <-ended:
		joiner.Close()
		return nil, nil, errJoinerEnded
	case <-ctx.Done():
		joiner.Close()
		return nil, nil, ctx.Err()
	}
}

// Done is closed when the bridge is.
func (rb *RelayBridge) Done() <-chan struct{} {
	return rb.done
}
