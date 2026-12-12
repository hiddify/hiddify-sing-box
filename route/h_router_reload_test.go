package route

import (
	"sync"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

// A rule-set that updates asks the router whether any rule-set holds a process rule, while a hot
// reload replaces the router's rule-sets: the two must not touch the list unguarded. Run with -race.
func TestH_RuleSetUpdateDuringReload(t *testing.T) {
	router := &Router{}
	var group sync.WaitGroup
	group.Add(2)
	go func() {
		defer group.Done()
		for range 2000 {
			router.updateRuleSetFindProcessLevel() // what a rule-set's update callback runs
		}
	}()
	go func() {
		defer group.Done()
		for range 2000 {
			router.rulesAccess.Lock() // as ReloadRules swaps them
			router.ruleSets = make([]adapter.RuleSet, 0)
			router.rulesAccess.Unlock()
		}
	}()
	group.Wait()
	if router.NeedFindProcess() {
		t.Fatal("no rule-set, no process rule")
	}
}
