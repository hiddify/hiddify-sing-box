package inbound

import (
	"sync"

	"github.com/sagernet/sing-tun"
	N "github.com/sagernet/sing/common/network"
)

// EnterFlow is Enter for a flow: what the network stack of a tunnel forwards packet by packet, without a
// connection. name is the name the flow was judged by.
func (u *Users) EnterFlow(number int, name string, verdict tun.FlowVerdict) tun.FlowVerdict {
	newTracker := verdict.NewTracker
	if newTracker == nil { // not a flow
		return verdict
	}
	verdict.NewTracker = func() tun.FlowTracker {
		tracker := newTracker()
		if tracker == nil {
			return nil
		}
		return &userFlow{FlowTracker: tracker, users: u, number: number, name: name}
	}
	return verdict
}

type userFlow struct {
	tun.FlowTracker
	users  *Users
	number int
	name   string
	access sync.Mutex
	leave  N.CloseHandlerFunc
}

type flowCloser struct{ tun.FlowHandle }

func (c flowCloser) Close() error {
	c.CloseFlow()
	return nil
}

func (f *userFlow) AttachFlow(handle tun.FlowHandle) {
	f.FlowTracker.AttachFlow(handle)
	f.access.Lock() // a flow that ends now waits for leave
	name, leave, loaded := f.users.Enter(f.number, flowCloser{handle}, nil)
	f.leave = leave
	f.access.Unlock()
	if !loaded || name != f.name { // the list changed since
		handle.CloseFlow()
	}
}

func (f *userFlow) CloseFlow(reason tun.FlowCloseReason) {
	f.access.Lock()
	leave := f.leave
	f.leave = nil
	f.access.Unlock()
	if leave != nil {
		leave(nil)
	}
	f.FlowTracker.CloseFlow(reason)
}
