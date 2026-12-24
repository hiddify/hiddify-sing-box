//go:build with_tailscale && with_gvisor

package tailscale

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
	F "github.com/sagernet/sing/common/format"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/tailscale/ipn/store"
	"github.com/sagernet/tailscale/tsnet"

	"github.com/stretchr/testify/require"
)

// The files set aside are the ones Tailscale cannot use, and no other.
func TestH_SetAsideCorruptState(t *testing.T) {
	t.Parallel()
	now := time.Unix(1765000000, 0)
	for _, sample := range []struct {
		name, content string
		corrupt       bool
	}{
		{"logged in", `{"_machinekey":"cHJpdmtleQ==","_current-profile":"cA=="}`, false},
		{"fresh", `{}`, false},
		{"empty", ``, true},
		{"sealed by the TPM", `{"key":"a","nonce":"b","data":"c"}`, false},
		{"cut short", `{"_machinekey":"cHJp`, true},
		{"zeros", "\x00\x00\x00\x00", true},
		{"spaces", "  \n", true},
		{"array", `[]`, true},
		{"number", `{"_machinekey":1}`, true},
		{"bad base64", `{"_machinekey":"%%%"}`, true},
		{"null", `null`, true},
	} {
		t.Run(sample.name, func(t *testing.T) {
			directory := t.TempDir()
			statePath := filepath.Join(directory, hStateFileName)
			moved := statePath + ".corrupt-1765000000"
			require.NoError(t, os.WriteFile(statePath, []byte(sample.content), 0o600))
			if sample.name != "null" && sample.name != "sealed by the TPM" {
				// the check agrees with Tailscale; it loads a null and panics later, and what it
				// does with a sealed file depends on the machine
				_, err := store.New(t.Logf, hCopy(t, statePath))
				require.Equal(t, sample.corrupt, err != nil, "%v", err)
			}
			var warnings []string
			require.NoError(t, hSetAsideCorruptState(directory, now, func(args ...any) {
				warnings = append(warnings, F.ToString(args...))
			}))
			if !sample.corrupt {
				require.FileExists(t, statePath)
				require.NoFileExists(t, moved)
				require.Empty(t, warnings)
				return
			}
			require.NoFileExists(t, statePath)
			content, err := os.ReadFile(moved)
			require.NoError(t, err)
			require.Equal(t, sample.content, string(content))
			require.Len(t, warnings, 1)
			require.Contains(t, warnings[0], "log in again")

			// a second one in the same second does not replace the first
			require.NoError(t, os.WriteFile(statePath, []byte("{"), 0o600))
			require.NoError(t, hSetAsideCorruptState(directory, now, func(...any) {}))
			require.FileExists(t, moved+"-2")
			content, err = os.ReadFile(moved)
			require.NoError(t, err)
			require.Equal(t, sample.content, string(content))
		})
	}
	require.NoError(t, hSetAsideCorruptState(t.TempDir(), now, func(...any) { t.Error("warned without a file") }))
}

func hCopy(t *testing.T, path string) string {
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	copied := filepath.Join(t.TempDir(), filepath.Base(path))
	require.NoError(t, os.WriteFile(copied, content, 0o600))
	return copied
}

// An endpoint that fails in a start stage, called by a real scope as the box does: the stage
// returns (it does not wait for itself), what the endpoint opened is closed, and every call the
// app makes answers with the error.
func TestH_StartFailureStaysInTheEndpoint(t *testing.T) {
	t.Parallel()
	blocker := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	logger := log.NewNOPFactory().NewLogger("tailscale")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	endpoint := &Endpoint{
		ctx:      ctx,
		logger:   logger,
		server:   &tsnet.Server{Dir: filepath.Join(blocker, "tailscale")}, // a directory in a file
		taildrop: newTaildropManager(ctx, logger, "ts", filepath.Join(t.TempDir(), "Taildrop"), nil),
	}
	scope := adapter.NewScope(ctx, logger)
	var closed atomic.Bool
	started := make(chan error, 1)
	go func() {
		started <- scope.Start("opener", hOpener{endpoint, &closed}, adapter.StartStateInitialize)
	}()
	select {
	case err := <-started:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the failed stage waits for itself")
	}
	require.True(t, closed.Load(), "what the endpoint started is left open")
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, scope.Start("tailscale", endpoint, stage))
	}
	require.False(t, endpoint.started.Load())
	require.Equal(t, adapter.StatusFailed, adapter.Outbound(endpoint).Status())
	require.ErrorContains(t, adapter.StatusError(endpoint), "create state directory")
	require.Equal(t, adapter.PreMatchContinue, endpoint.PreMatchFlow(N.NetworkTCP, M.ParseAddr("100.64.0.1")))
	require.Error(t, endpoint.AttachReturn(hReturn{}))

	statuses := make(chan *adapter.TailscaleEndpointStatus, 2)
	subscribed, unsubscribe := context.WithCancel(ctx)
	ended := make(chan error, 1)
	go func() {
		ended <- endpoint.SubscribeTailscaleStatus(subscribed, func(status *adapter.TailscaleEndpointStatus) { statuses <- status })
	}()
	status := <-statuses
	require.Equal(t, "Failed", status.BackendState)
	require.Contains(t, status.Error, "create state directory")
	select {
	case err := <-ended:
		t.Fatalf("the subscription ended while the app listens: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	unsubscribe()
	require.ErrorIs(t, <-ended, context.Canceled)

	destination := M.ParseSocksaddrHostPort("100.64.0.1", 80)
	_, err := endpoint.DialContext(ctx, N.NetworkTCP, destination)
	require.ErrorContains(t, err, "Tailscale failed to start")
	require.ErrorContains(t, err, "create state directory")
	_, err = endpoint.ListenPacket(ctx, destination)
	require.ErrorContains(t, err, "Tailscale failed to start")
	require.ErrorContains(t, endpoint.Logout(ctx), "Tailscale failed to start")
	require.ErrorContains(t, endpoint.StartTailscalePing(ctx, "100.64.0.1", func(*adapter.TailscalePingResult) {}), "Tailscale failed to start")
	require.NoError(t, scope.Close())
}

// hOpener starts the endpoint with something of it already open.
type hOpener struct {
	*Endpoint
	closed *atomic.Bool
}

func (o hOpener) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	o.hScope = adapter.NewScope(scope.Context(), log.NewNOPFactory().NewLogger("tailscale"))
	o.hScope.Add(func() error {
		o.closed.Store(true)
		return nil
	})
	return o.Endpoint.Start(stage, scope)
}

type hReturn struct{ tun.Return }
