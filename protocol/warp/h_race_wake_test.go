package warp

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

// Auto mode waits up to five minutes before it starts over on a network that let no tunnel through. A
// network change ends the wait: it went on, and WARP stayed dead on a network that works.
func TestH_WARPNetworkChangeEndsRaceWait(t *testing.T) {
	ep := hNewWARP(t, hTestContext(t), option.WARPEndpointOptions{Mode: modeAuto})
	ep.InterfaceUpdated(context.Background()) // before the wait: does not end it
	ep.fruitless.Store(10)
	again := make(chan bool, 1)
	go func() { again <- ep.waitRaceAgain(ep.done) }()
	select {
	case <-again:
		t.Fatal("did not wait")
	case <-time.After(100 * time.Millisecond):
	}
	ep.InterfaceUpdated(context.Background())
	select {
	case goOn := <-again:
		require.True(t, goOn)
	case <-time.After(2 * time.Second):
		t.Fatal("still waiting for the last network")
	}
}
