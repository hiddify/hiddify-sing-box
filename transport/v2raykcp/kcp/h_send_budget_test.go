package kcp

import (
	"testing"

	"github.com/sagernet/sing/common"
)

// The uploads of a client share one budget, each can always send something, and all is given back. The sessions of a
// server, other people's, keep their own windows unless memory is short.
func TestH_SendBudget(t *testing.T) {
	previous := common.LowMemory
	t.Cleanup(func() { common.SetLowMemory(previous) })
	const connections = 20
	for name, test := range map[string]struct {
		lowMemory, client bool
		budget            *sendBudget
	}{
		"client": {false, true, &clientBudget}, "small client": {true, true, &smallBudget},
		"server": {false, false, nil}, "small server": {true, false, &smallBudget},
	} {
		common.SetLowMemory(test.lowMemory)
		config := &Config{Mtu: 1350, Tti: 50, UplinkCapacity: 5, DownlinkCapacity: 20, CwndMultiplier: 1, MaxSendingWindow: 2 << 20, Client: test.client}
		var workers []*SendingWorker
		var total int64
		for range connections {
			worker := NewSendingWorker(&Connection{Config: config, roundTrip: &RoundTripInfo{}})
			for worker.Push(newPayload(1332)) {
			}
			workers = append(workers, worker)
			length := worker.window.Len()
			total += int64(length) * 2048
			if length < sendWindowLeast {
				t.Fatal(name, ": a window has only ", length)
			}
			if test.budget == nil && length < config.hUsefulSending(0) {
				t.Fatal(name, ": a session has ", length, " as others are busy")
			}
		}
		if test.budget != nil && (total < test.budget.most || total > test.budget.most+connections*sendWindowLeast*2048) {
			t.Fatal(name, ": ", total, " bytes wait")
		}
		for i, worker := range workers {
			if i%2 == 0 {
				worker.ProcessReceivingNext(worker.nextNumber)
			}
			worker.Release()
		}
		if clientBudget.waiting.Load() != 0 || smallBudget.waiting.Load() != 0 {
			t.Fatal(name, ": not all is given back")
		}
	}
}

// Uploads that run together get equal parts of the budget: on a long line one window may hold a third of it.
func TestH_SendBudgetShares(t *testing.T) {
	const connections = 8
	config := &Config{Mtu: 1350, Tti: 50, UplinkCapacity: 5, CwndMultiplier: 1, MaxSendingWindow: 2 << 20, Client: true}
	var workers []*SendingWorker
	for range connections {
		worker := NewSendingWorker(&Connection{Config: config, roundTrip: &RoundTripInfo{lowest: 400}})
		for worker.Push(newPayload(1332)) {
		}
		workers = append(workers, worker)
	}
	// the acknowledgements come, the first connections always first
	for range 100 {
		for _, worker := range workers {
			worker.ProcessReceivingNext(worker.window.FirstNumber() + 32)
			for worker.Push(newPayload(1332)) {
			}
		}
	}
	least, most := workers[0].window.Len(), workers[0].window.Len()
	for _, worker := range workers {
		least, most = min(least, worker.window.Len()), max(most, worker.window.Len())
	}
	if most > 2*least {
		t.Error("the windows have from ", least, " to ", most, " segments")
	}
	for _, worker := range workers {
		worker.Release()
	}
	if clientBudget.waiting.Load() != 0 || clientBudget.senders.Load() != 0 {
		t.Error("not all is given back")
	}
}
