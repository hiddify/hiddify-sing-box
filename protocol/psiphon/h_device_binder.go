package psiphon

import (
	"context"
	"os"
	"syscall"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/service"
)

// deviceBinder binds the tunnel core's own sockets to the physical network, as sing-box's default
// dialer binds its own (common/dialer/default.go): in VPN mode they would go back into the TUN
// otherwise. It is used where the core dials by itself, without the SOCKS bridge (in-proxy, see
// h_protocol_mode.go).
type deviceBinder struct {
	control control.Func
}

// newDeviceBinder is the binder of the network manager of ctx; nil when there is nothing to bind
// (no network manager, or no interface to detect).
func newDeviceBinder(ctx context.Context) *deviceBinder {
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	if networkManager == nil {
		return nil
	}
	var controls control.Func
	defaultOptions := networkManager.DefaultOptions()
	if networkManager.AutoDetectInterface() {
		platformInterface := service.FromContext[adapter.PlatformInterface](ctx)
		if platformInterface != nil && platformInterface.UsePlatformNetworkInterfaces() {
			controls = control.Append(controls, networkManager.ProtectFunc())
		} else {
			controls = control.Append(controls, networkManager.AutoDetectInterfaceFunc(nil))
		}
	} else if defaultOptions.BindInterface != "" {
		controls = control.Append(controls, control.BindToInterface(networkManager.InterfaceFinder(), defaultOptions.BindInterface, -1))
	}
	if defaultOptions.RoutingMark != 0 && networkManager.AutoRedirectOutputMark() == 0 {
		controls = control.Append(controls, control.RoutingMark(defaultOptions.RoutingMark))
	}
	controls = control.Append(controls, networkManager.AutoRedirectOutputMarkFunc())
	if controls == nil {
		return nil
	}
	return &deviceBinder{control: controls}
}

// BindToDevice implements psiphon.DeviceBinder.
func (b *deviceBinder) BindToDevice(fileDescriptor int) (string, error) {
	return "", b.control(socketNetwork(fileDescriptor), "", rawSocket(fileDescriptor))
}

// rawSocket is a socket the tunnel core opened, as a syscall.RawConn for the control functions.
type rawSocket int

func (s rawSocket) Control(f func(fd uintptr)) error {
	f(uintptr(s))
	return nil
}

func (s rawSocket) Read(func(fd uintptr) bool) error  { return os.ErrInvalid }
func (s rawSocket) Write(func(fd uintptr) bool) error { return os.ErrInvalid }

var _ syscall.RawConn = rawSocket(0)
