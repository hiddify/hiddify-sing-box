package route

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	"github.com/sagernet/sing-box/common/taskmonitor"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	E "github.com/sagernet/sing/common/exceptions"
)

// H: hot reload of the route rules and rule-sets.

type hReloadState struct {
	access   sync.Mutex // one hot reload of the rules at a time, and none once closed
	reloaded bool       // a hot reload replaced the rules
	closed   bool
	searcher process.Searcher // the process searcher, when a hot reload created it
}

// hRuleSets is the rule-sets of now: a hot reload replaces them while one of them updates.
func (r *Router) hRuleSets() []adapter.RuleSet {
	r.rulesAccess.RLock()
	defer r.rulesAccess.RUnlock()
	return r.ruleSets
}

func ruleSetContent(options option.RuleSet) []byte {
	content, _ := json.Marshal(options)
	return content
}

// ReloadRules replaces the route rules and rule-sets of a started router. A rule-set whose
// options did not change is kept as it is (no new download); new and changed ones are started
// before anything is switched, and on an error the router keeps its current rules.
func (r *Router) ReloadRules(ctx context.Context, ruleOptions []option.Rule, ruleSetOptions []option.RuleSet) error {
	r.hReload.access.Lock()
	defer r.hReload.access.Unlock()
	if r.hReload.closed {
		return E.New("router closed")
	}
	r.rulesAccess.RLock()
	oldRuleSets := r.ruleSets
	oldRuleSetMap := r.ruleSetMap
	oldContents := r.ruleSetContents
	oldRules := r.rules
	r.rulesAccess.RUnlock()

	newRuleSetMap := make(map[string]adapter.RuleSet)
	newContents := make(map[string][]byte)
	var newRuleSets, createdRuleSets []adapter.RuleSet
	closeCreated := func() {
		for _, ruleSet := range createdRuleSets {
			_ = ruleSet.Close()
		}
	}
	for i, options := range ruleSetOptions {
		content := ruleSetContent(options)
		for _, tag := range options.Tag {
			if _, exists := newRuleSetMap[tag]; exists {
				closeCreated()
				return E.New("duplicate rule-set tag: ", tag)
			}
			ruleSet, loaded := oldRuleSetMap[tag]
			if !loaded || !bytes.Equal(oldContents[tag], content) {
				var err error
				ruleSet, err = R.NewRuleSet(r.ctx, r.logger, tag, options)
				if err != nil {
					closeCreated()
					return E.Cause(err, "parse rule-set[", i, "]")
				}
				createdRuleSets = append(createdRuleSets, ruleSet)
			}
			newRuleSets = append(newRuleSets, ruleSet)
			newRuleSetMap[tag] = ruleSet
			newContents[tag] = content
		}
	}
	if len(createdRuleSets) > 0 {
		startContext := adapter.NewHTTPStartContext()
		for _, ruleSet := range createdRuleSets {
			if err := ruleSet.StartContext(ctx, startContext); err != nil {
				startContext.Close()
				closeCreated()
				return E.Cause(err, "initialize rule-set ", ruleSet.Name())
			}
		}
		startContext.Close()
	}

	// rules find their rule-sets through RuleSet(tag), so the new rule-sets go in first
	r.rulesAccess.Lock()
	r.ruleSets, r.ruleSetMap, r.ruleSetContents = newRuleSets, newRuleSetMap, newContents
	r.rulesAccess.Unlock()
	restoreRuleSets := func() {
		r.rulesAccess.Lock()
		r.ruleSets, r.ruleSetMap, r.ruleSetContents = oldRuleSets, oldRuleSetMap, oldContents
		r.rulesAccess.Unlock()
		closeCreated()
	}
	newRules := make([]adapter.Rule, 0, len(ruleOptions))
	closeNewRules := func() {
		for _, rule := range newRules {
			_ = rule.Close()
		}
	}
	for i, options := range ruleOptions {
		if err := R.ValidateNoNestedRuleActions(options); err != nil {
			closeNewRules()
			restoreRuleSets()
			return E.Cause(err, "parse rule[", i, "]")
		}
		rule, err := R.NewRule(r.ctx, r.logger, options, false)
		if err != nil {
			closeNewRules()
			restoreRuleSets()
			return E.Cause(err, "parse rule[", i, "]")
		}
		newRules = append(newRules, rule)
	}
	for i, rule := range newRules {
		if err := rule.Start(); err != nil {
			closeNewRules()
			restoreRuleSets()
			return E.Cause(err, "initialize rule[", i, "]")
		}
	}

	r.rulesAccess.Lock()
	r.rules = newRules
	r.rulesAccess.Unlock()
	r.hReload.reloaded = true
	for _, rule := range oldRules {
		_ = rule.Close()
	}
	for tag, ruleSet := range oldRuleSetMap {
		if newRuleSetMap[tag] != ruleSet {
			_ = ruleSet.Close()
		}
	}
	if r.ruleSetUpdater != nil {
		_ = r.ruleSetUpdater.Close()
	}
	r.ruleSetUpdater = R.NewRuleSetUpdater(r.ctx, r.logger, newRuleSets)
	if r.ruleSetUpdater != nil { // nil without remote rule-sets
		r.ruleSetUpdater.Start()
	}
	r.network.Initialize(newRuleSets)
	for _, ruleSet := range createdRuleSets {
		ruleSet.Cleanup()
		ruleSet.RegisterCallback(func(adapter.RuleSet) {
			r.updateRuleSetFindProcessLevel()
		})
	}
	r.updateRuleSetFindProcessLevel()
	for _, options := range ruleSetOptions {
		if options.Type != C.RuleSetTypeInline {
			r.hasUpdatableRuleSet = true // as Initialize: a file or a remote rule-set may gain a process rule at its next update
		}
	}
	// as NewRouter: the new rules may need more of the connection owner; never less, the
	// searcher and the find_process option stay
	if hasRule(ruleOptions, isProcessPathRule) {
		r.staticFindProcessLevel = max(r.staticFindProcessLevel, process.FindLevelPath)
	} else if hasRule(ruleOptions, isProcessOwnerRule) {
		r.staticFindProcessLevel = max(r.staticFindProcessLevel, process.FindLevelOwner)
	}
	hadSearcher := r.processSearcher != nil
	r.initProcessSearcher(taskmonitor.New(r.logger, C.StartTimeout))
	if !hadSearcher && r.processSearcher != nil {
		r.hReload.searcher = r.processSearcher
	}
	r.logger.Info("reloaded ", len(newRules), " rules and ", len(newRuleSets), " rule-sets (", len(createdRuleSets), " new)")
	return nil
}

// hCloseReloaded closes, with the router, what hot reloads left running: the rule-set updater, the
// rules, the process searcher and the rule-sets that were not there at the start (startRuleSets,
// which the scope closes itself). Without it they outlived the box: the updater kept fetching.
func (r *Router) hCloseReloaded(startRuleSets []adapter.RuleSet) func() error {
	return func() error {
		r.hReload.access.Lock()
		defer r.hReload.access.Unlock()
		if r.hReload.closed {
			return nil
		}
		r.hReload.closed = true
		if !r.hReload.reloaded {
			return nil // nothing but what the scope closes
		}
		if r.ruleSetUpdater != nil {
			_ = r.ruleSetUpdater.Close()
		}
		r.rulesAccess.RLock()
		rules, ruleSets := r.rules, r.ruleSets
		r.rulesAccess.RUnlock()
		for _, rule := range rules {
			_ = rule.Close()
		}
		var err error
		for _, ruleSet := range ruleSets {
			if !slices.Contains(startRuleSets, ruleSet) {
				err = E.Append(err, ruleSet.Close(), func(err error) error {
					return E.Cause(err, "close rule-set ", ruleSet.Name())
				})
			}
		}
		if r.hReload.searcher != nil {
			err = E.Append(err, r.hReload.searcher.Close(), func(err error) error {
				return E.Cause(err, "close process searcher")
			})
		}
		return err
	}
}
