//go:build linux && !android

package route

import (
	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/godbus/dbus/v5"
)

// H: sleep and wake on desktop Linux, from systemd-logind's PrepareForSleep signal.

const (
	hLogindService   = "org.freedesktop.login1"
	hLogindPath      = dbus.ObjectPath("/org/freedesktop/login1")
	hLogindInterface = "org.freedesktop.login1.Manager"
	hLogindSleep     = "PrepareForSleep"
)

type hSleepAction int

const (
	hSleepNone hSleepAction = iota
	hSleepSuspend
	hSleepResume
)

// hPrepareForSleepAction maps a D-Bus signal to what it asks for: PrepareForSleep(true) is the
// device going to sleep, PrepareForSleep(false) the device awake again. Any other signal is
// hSleepNone.
func hPrepareForSleepAction(signal *dbus.Signal) hSleepAction {
	if signal == nil || signal.Name != hLogindInterface+"."+hLogindSleep || len(signal.Body) != 1 {
		return hSleepNone
	}
	if signal.Path != "" && signal.Path != hLogindPath {
		return hSleepNone
	}
	start, isBool := signal.Body[0].(bool)
	if !isBool {
		return hSleepNone
	}
	if start {
		return hSleepSuspend
	}
	return hSleepResume
}

// hOnSleepSignal acts on a PrepareForSleep signal that fromLogind confirms: any process on the
// system bus may send a signal with logind's path, interface and member (also straight to this
// connection, past the match rule), and a forged one would close every connection.
func (r *NetworkManager) hOnSleepSignal(signal *dbus.Signal, fromLogind func(sender string) bool) {
	action := hPrepareForSleepAction(signal)
	if action != hSleepNone && !fromLogind(signal.Sender) {
		r.logger.Warn("sleep listener: ignored a ", hLogindSleep, " not sent by logind, from ", signal.Sender)
		return
	}
	switch action {
	case hSleepSuspend:
		r.logger.Info("device going to sleep")
		r.hDeviceSuspend()
	case hSleepResume:
		r.logger.Info("device awake")
		r.hDeviceResume()
	}
}

// hStartPowerListener listens to logind's PrepareForSleep on the system bus until the scope
// closes. Without a system bus or logind there is nothing to listen to, and the start goes on.
func (r *NetworkManager) hStartPowerListener(scope *adapter.Scope) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		r.logger.Debug("sleep listener: no system bus: ", err)
		return
	}
	var hasLogind bool
	err = conn.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, hLogindService).Store(&hasLogind)
	if err != nil || !hasLogind {
		if err == nil {
			err = E.New("logind is not running")
		}
		r.logger.Debug("sleep listener: ", err)
		_ = conn.Close()
		return
	}
	matchOptions := []dbus.MatchOption{
		dbus.WithMatchSender(hLogindService),
		dbus.WithMatchObjectPath(hLogindPath),
		dbus.WithMatchInterface(hLogindInterface),
		dbus.WithMatchMember(hLogindSleep),
	}
	err = conn.AddMatchSignal(matchOptions...)
	if err != nil {
		r.logger.Warn("sleep listener: ", err)
		_ = conn.Close()
		return
	}
	// The unique name that owns logind's name now; asked each time, as it changes when logind
	// restarts, and the signal is rare.
	fromLogind := func(sender string) bool {
		var owner string
		err := conn.BusObject().Call("org.freedesktop.DBus.GetNameOwner", 0, hLogindService).Store(&owner)
		return err == nil && sender != "" && sender == owner
	}
	signals := make(chan *dbus.Signal, 8)
	conn.Signal(signals)
	ctx := scope.Context()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case signal, ok := <-signals:
				if !ok {
					return
				}
				if ctx.Err() != nil {
					return
				}
				r.hOnSleepSignal(signal, fromLogind)
			}
		}
	}()
	scope.Add(func() error {
		conn.RemoveSignal(signals)
		_ = conn.RemoveMatchSignal(matchOptions...)
		err := conn.Close()
		<-done
		return err
	})
	r.logger.Debug("sleep listener started")
}
