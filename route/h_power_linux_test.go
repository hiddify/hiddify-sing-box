//go:build linux && !android

package route

import (
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/require"
)

func TestH_PrepareForSleepAction(t *testing.T) {
	signal := func(name string, path dbus.ObjectPath, body ...any) *dbus.Signal {
		return &dbus.Signal{Name: name, Path: path, Body: body}
	}
	const name = "org.freedesktop.login1.Manager.PrepareForSleep"
	for _, test := range []struct {
		description string
		signal      *dbus.Signal
		action      hSleepAction
	}{
		{"going to sleep", signal(name, "/org/freedesktop/login1", true), hSleepSuspend},
		{"awake", signal(name, "/org/freedesktop/login1", false), hSleepResume},
		{"no path", signal(name, "", false), hSleepResume},
		{"nil", nil, hSleepNone},
		{"other member", signal("org.freedesktop.login1.Manager.PrepareForShutdown", "/org/freedesktop/login1", true), hSleepNone},
		{"other path", signal(name, "/org/freedesktop/login1/session/1", true), hSleepNone},
		{"no argument", signal(name, "/org/freedesktop/login1"), hSleepNone},
		{"not a bool", signal(name, "/org/freedesktop/login1", "true"), hSleepNone},
		{"two arguments", signal(name, "/org/freedesktop/login1", true, false), hSleepNone},
	} {
		require.Equal(t, test.action, hPrepareForSleepAction(test.signal), test.description)
	}
}

// The logind signals go to the suspend and resume handling: PrepareForSleep(true) pauses and
// resets, PrepareForSleep(false) wakes and resets again. A signal from another sender is ignored.
func TestH_PrepareForSleepSignalSuspendsAndResumes(t *testing.T) {
	manager, httpClients, pauseManager := hPowerTestManager(t)
	const name = "org.freedesktop.login1.Manager.PrepareForSleep"
	const logind = ":1.5"
	fromLogind := func(sender string) bool { return sender == logind }

	manager.hOnSleepSignal(&dbus.Signal{Sender: ":1.99", Name: name, Path: "/org/freedesktop/login1", Body: []any{true}}, fromLogind)
	require.False(t, pauseManager.IsDevicePaused(), "a signal not sent by logind changes nothing")
	require.EqualValues(t, 0, httpClients.resets.Load())

	manager.hOnSleepSignal(&dbus.Signal{Sender: logind, Name: name, Path: "/org/freedesktop/login1", Body: []any{true}}, fromLogind)
	require.True(t, pauseManager.IsDevicePaused())
	require.EqualValues(t, 1, httpClients.resets.Load())

	manager.hOnSleepSignal(&dbus.Signal{Sender: logind, Name: "org.freedesktop.DBus.NameOwnerChanged", Body: []any{"a", "b", "c"}}, fromLogind)
	require.True(t, pauseManager.IsDevicePaused(), "another signal changes nothing")

	manager.hOnSleepSignal(&dbus.Signal{Sender: ":1.99", Name: name, Path: "/org/freedesktop/login1", Body: []any{false}}, fromLogind)
	require.True(t, pauseManager.IsDevicePaused(), "a wake not sent by logind changes nothing")

	manager.hOnSleepSignal(&dbus.Signal{Sender: logind, Name: name, Path: "/org/freedesktop/login1", Body: []any{false}}, fromLogind)
	require.False(t, pauseManager.IsDevicePaused())
	require.Eventually(t, func() bool { return httpClients.resets.Load() == 2 }, 3*time.Second, 10*time.Millisecond)
}
