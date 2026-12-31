package inbound

import (
	"testing"
	"time"

	"github.com/sagernet/sing-tun"

	"github.com/stretchr/testify/require"
)

type hTestTracker struct{ closed chan tun.FlowCloseReason }

func (hTestTracker) AttachFlow(tun.FlowHandle)              {}
func (hTestTracker) CountForward(int)                       {}
func (hTestTracker) CountReverse(int)                       {}
func (hTestTracker) FlowEstablished()                       {}
func (t hTestTracker) CloseFlow(reason tun.FlowCloseReason) { t.closed <- reason }

// hTestFlow is a flow as the stack has it: closing it tells its tracker.
type hTestFlow struct{ tracker tun.FlowTracker }

func (f hTestFlow) CloseFlow() { f.tracker.CloseFlow(tun.FlowCloseReset) }

func TestH_UsersFlows(t *testing.T) {
	users, numbers := NewUsers([]string{"anna", "ben"}, []string{"1", "2"})
	open := func(number int, judgedAs string) chan tun.FlowCloseReason {
		closed := make(chan tun.FlowCloseReason, 1)
		verdict := users.EnterFlow(number, judgedAs, tun.FlowVerdict{NewTracker: func() tun.FlowTracker { return hTestTracker{closed} }})
		tracker := verdict.NewTracker()
		tracker.AttachFlow(hTestFlow{tracker})
		return closed
	}
	isOpen := func(closed chan tun.FlowCloseReason) bool {
		select {
		case <-closed:
			return false
		case <-time.After(50 * time.Millisecond):
			return true
		}
	}
	anna, ben := open(numbers[0], "anna"), open(numbers[1], "ben")
	require.Equal(t, 2, users.Count())
	_, apply := users.Update([]string{"ben"}, []string{"2"})
	apply()
	require.False(t, isOpen(anna))
	require.True(t, isOpen(ben))
	require.False(t, isOpen(open(numbers[0], "anna")), "judged before anna went")
	require.Equal(t, 1, users.Count())

	_, apply = users.Update([]string{"ben.vip"}, []string{"2"})
	apply()
	require.False(t, isOpen(ben), "the rules for the old name let it in")
	require.False(t, isOpen(open(numbers[1], "ben")), "judged by the old name")
	require.True(t, isOpen(open(numbers[1], "ben.vip")))
	require.Equal(t, 1, users.Count())

	require.Nil(t, users.EnterFlow(numbers[1], "ben.vip", tun.FlowVerdict{}).NewTracker, "a connection comes by itself")
}
