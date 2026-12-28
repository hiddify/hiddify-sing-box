package adapter

import "sync"

// changeListeners are channels told that something changed, without what.
type changeListeners struct {
	access   sync.Mutex
	channels map[chan struct{}]struct{}
}

func (l *changeListeners) subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	l.access.Lock()
	if l.channels == nil {
		l.channels = make(map[chan struct{}]struct{})
	}
	l.channels[ch] = struct{}{}
	l.access.Unlock()
	return ch, func() {
		l.access.Lock()
		delete(l.channels, ch)
		l.access.Unlock()
	}
}

func (l *changeListeners) notify() {
	l.access.Lock()
	defer l.access.Unlock()
	for ch := range l.channels {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}
