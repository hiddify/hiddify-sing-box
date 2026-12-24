package tunnel

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"

	"github.com/stretchr/testify/require"
)

// hJoiner is a joiner whose joins the test plays.
type hJoiner struct {
	onConnected func(DataTunnel)
	tunnels     chan DataTunnel // each is one join; closed, the joiner gives up
}

func (j *hJoiner) RunWithParams(string) {
	for tun := range j.tunnels {
		j.onConnected(tun)
	}
}
func (j *hJoiner) MarkConfigAcked() {}
func (j *hJoiner) Close()           {}

func (j *hJoiner) run(ctx context.Context) (*RelayBridge, func(), error) {
	return RunJoiner(ctx, j, "", func(fn func(DataTunnel)) { j.onConnected = fn }, log.NewNOPFactory().Logger())
}

// The tunnel of a later join takes the place of the first: connections went on into the dead
// one, so the outbound never worked again after its call had dropped once.
func TestH_JoinerUsesTheTunnelOfALaterJoin(t *testing.T) {
	first, second := &hTunnel{}, &hTunnel{}
	joiner := &hJoiner{tunnels: make(chan DataTunnel, 2)}
	joiner.tunnels <- first
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	bridge, _, err := joiner.run(ctx)
	require.NoError(t, err)
	joiner.tunnels <- second
	require.Eventually(t, func() bool { return bridge.currentTunnel() == DataTunnel(second) }, 5*time.Second, time.Millisecond)

	dialed := make(chan error, 1)
	go func() {
		_, err := bridge.DialContext(ctx, "192.0.2.1:80")
		dialed <- err
	}()
	require.Eventually(t, func() bool { return len(second.sentTypes(1)) == 1 }, 5*time.Second, time.Millisecond)
	second.receive(1, MsgConnectOK, nil)
	require.NoError(t, <-dialed)
	require.Empty(t, first.sentTypes(1))

	close(joiner.tunnels) // it gives up
	select {
	case <-bridge.Done():
	case <-ctx.Done():
		t.Fatal("the bridge of a joiner that gave up stayed open")
	}
}

// A first join that fails is an error at once: the connect waited until sing-box stopped, and
// was never tried again.
func TestH_JoinerThatFailsTheFirstJoinIsAnError(t *testing.T) {
	joiner := &hJoiner{tunnels: make(chan DataTunnel)}
	close(joiner.tunnels)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, err := joiner.run(ctx)
	require.ErrorIs(t, err, errJoinerEnded)
}
