//go:build with_tailscale

package tailscale

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/tailscale/ipn"
)

// A Tailscale endpoint that cannot start used to stop the whole core: one broken state file, and
// none of the user's other servers worked. Now only the endpoint fails. Its error is logged, its
// status is failed with the error as the reason, and what is sent to it fails with the same error.
//
// The usual cause, a tailscaled.state that a power loss cut short, is handled before Tailscale
// reads it: the file is set aside, and the node starts without a login.

const (
	hStateFileName = "tailscaled.state"
	// hBackendStateFailed is the BackendState of an endpoint that failed to start. Tailscale has no
	// state of this name.
	hBackendStateFailed = "Failed"
)

// Start runs a start stage. It never returns an error: a failed endpoint stays down until it is
// created again, and the rest of the core runs without it.
func (t *Endpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if t.hScope == nil {
		// What the endpoint starts goes in a scope of its own, which a failure can close: scope
		// itself waits, when it closes, for this very stage to return.
		t.hScope = adapter.NewScope(scope.Context(), t.logger)
		scope.Add(t.hScope.Close)
	}
	if t.StatusError() != nil {
		return nil
	}
	err := t.startStage(stage, t.hScope)
	if err == nil && stage == adapter.StartStateInitialize {
		err = hSetAsideCorruptState(t.server.Dir, time.Now(), t.logger.Warn)
	}
	if err != nil {
		t.hFailStart(E.Cause(err, stage))
	}
	return nil
}

// hFailStart keeps the first error that failed the endpoint, and closes what it started.
func (t *Endpoint) hFailStart(err error) {
	if !t.hStartError.CompareAndSwap(nil, &err) {
		return
	}
	t.logger.Error("Tailscale failed to start, everything else runs without it: ", err)
	if t.hScope == nil {
		return
	}
	closeErr := t.hScope.Close()
	if closeErr != nil {
		t.logger.Debug("close after the failed start: ", closeErr)
	}
}

func (t *Endpoint) Status() adapter.Status {
	if t.StatusError() != nil {
		return adapter.StatusFailed
	}
	return t.Adapter.Status()
}

// StatusError is why the endpoint failed to start, or nil.
func (t *Endpoint) StatusError() error {
	if err := t.hStartError.Load(); err != nil {
		return *err
	}
	return nil
}

// hNotReady is the error of a call to an endpoint that is not started.
func (t *Endpoint) hNotReady() error {
	if err := t.StatusError(); err != nil {
		return E.Cause(err, "Tailscale failed to start")
	}
	return E.New("Tailscale is not ready yet")
}

// hSubscribeFailedStatus reports the failure once, and holds the subscription like that of a
// running endpoint.
func (t *Endpoint) hSubscribeFailedStatus(ctx context.Context, fn func(*adapter.TailscaleEndpointStatus), err error) error {
	fn(&adapter.TailscaleEndpointStatus{
		BackendState: hBackendStateFailed,
		Error:        err.Error(),
		KeyAuth:      t.keyAuth,
	})
	<-ctx.Done()
	return ctx.Err()
}

// hSetAsideCorruptState renames the state file in directory when Tailscale could not use it. The
// file is kept, never deleted: it may hold the node's keys. Tailscale handles a missing file
// itself, and reports one that cannot be read.
func hSetAsideCorruptState(directory string, now time.Time, warn func(args ...any)) error {
	statePath := filepath.Join(directory, hStateFileName)
	content, err := os.ReadFile(statePath)
	if err != nil {
		return nil
	}
	stateErr := hCheckState(content)
	if stateErr == nil {
		return nil
	}
	target, err := hCorruptStatePath(statePath, now)
	if err != nil {
		return err
	}
	err = os.Rename(statePath, target)
	if err != nil {
		return E.Cause(err, "set aside the corrupt state file")
	}
	warn("the state file ", statePath, " is corrupt (", stateErr, "), kept as ", filepath.Base(target),
		": Tailscale starts without a login, log in again")
	return nil
}

// hCheckState reads the state the way ipn/store.NewFileStore does.
func hCheckState(content []byte) error {
	var state map[ipn.StateKey][]byte
	err := json.Unmarshal(content, &state)
	if err != nil {
		if hIsSealedState(content) {
			return nil
		}
		return err
	}
	if state == nil { // a JSON null: the store loads it, and panics at its first write
		return E.New("the state is null")
	}
	return nil
}

// hIsSealedState reports a state encrypted with the TPM, which ipn/store tells by its keys.
func hIsSealedState(content []byte) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(content, &fields) != nil || len(fields) != 3 {
		return false
	}
	for _, name := range []string{"key", "nonce", "data"} {
		if _, found := fields[name]; !found {
			return false
		}
	}
	return true
}

func hCorruptStatePath(statePath string, now time.Time) (string, error) {
	base := statePath + ".corrupt-" + strconv.FormatInt(now.Unix(), 10)
	target := base
	for i := 2; i < 100; i++ {
		_, err := os.Lstat(target)
		if errors.Is(err, fs.ErrNotExist) {
			return target, nil
		}
		if err != nil {
			return "", err
		}
		target = base + "-" + strconv.Itoa(i)
	}
	return "", E.New("no free name for the corrupt state file ", statePath)
}
