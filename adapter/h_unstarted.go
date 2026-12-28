package adapter

import (
	"io"
	"sync"

	E "github.com/sagernet/sing/common/exceptions"
)

// Unstarted are the components that were created and that no scope has started, so none closes them.
// Some hold something from their creation on (a listener, a client with a timer), and a box is often
// made only to check its config: each check left that behind.
type Unstarted struct {
	access     sync.Mutex
	components map[io.Closer]struct{}
}

func (u *Unstarted) Add(component any) {
	closer, isCloser := component.(io.Closer)
	if !isCloser {
		return
	}
	u.access.Lock()
	defer u.access.Unlock()
	if u.components == nil {
		u.components = make(map[io.Closer]struct{})
	}
	u.components[closer] = struct{}{}
}

// Remove is called when a scope takes the component over.
func (u *Unstarted) Remove(component any) {
	closer, isCloser := component.(io.Closer)
	if !isCloser {
		return
	}
	u.access.Lock()
	defer u.access.Unlock()
	delete(u.components, closer)
	if len(u.components) == 0 {
		u.components = nil
	}
}

// Close closes those that are left.
func (u *Unstarted) Close() error {
	u.access.Lock()
	components := u.components
	u.components = nil
	u.access.Unlock()
	var err error
	for component := range components {
		err = E.Errors(err, component.Close())
	}
	return err
}
