package urltest

import (
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// NotifyUpdated runs after every test of every URL test group, next to the writes of the other
// groups: it must not take the read lock twice, or a write that arrives in between stops the
// storage for good.
func TestH_NotifyUpdatedWithConcurrentStore(t *testing.T) {
	storage := NewHistoryStorage()
	done := make(chan struct{})
	go func() {
		defer close(done)
		var group sync.WaitGroup
		for range 4 {
			group.Add(2)
			go func() {
				defer group.Done()
				for range 20000 {
					storage.NotifyUpdated()
				}
			}()
			go func() {
				defer group.Done()
				for range 20000 {
					storage.StoreURLTestHistory("a", &adapter.URLTestHistory{Delay: 1, Time: time.Now()})
				}
			}()
		}
		group.Wait()
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("NotifyUpdated and StoreURLTestHistory deadlocked")
	}
}

// An entry is updated in place, so a reader gets its own copy: a group reads the delay of every
// member for each connection while tests store new results (run with -race).
func TestH_LoadURLTestHistoryWhileStoring(t *testing.T) {
	storage := NewHistoryStorage()
	storage.StoreURLTestHistory("a", &adapter.URLTestHistory{Delay: 1, Time: time.Now()})
	var group sync.WaitGroup
	group.Add(2)
	go func() {
		defer group.Done()
		for i := range 2000 {
			storage.StoreURLTestHistory("a", &adapter.URLTestHistory{Delay: uint16(i), Time: time.Now()})
			storage.UpdateURLTestHistory(map[string]*adapter.URLTestHistory{"a": {Delay: uint16(i), Time: time.Now()}}, []string{"a"})
		}
	}()
	go func() {
		defer group.Done()
		for range 2000 {
			if history := storage.LoadURLTestHistory("a"); history == nil || history.Time.IsZero() {
				t.Error("missing history")
				return
			}
		}
	}()
	group.Wait()
}
