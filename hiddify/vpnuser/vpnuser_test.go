package vpnuser

import (
	"testing"
	"time"

	"github.com/sagernet/sing-tun"

	"github.com/stretchr/testify/require"
)

type closer chan struct{}

func (c closer) Close() error {
	close(c)
	return nil
}

func (c closer) closed() bool {
	select {
	case <-c:
		return true
	case <-time.After(50 * time.Millisecond):
		return false
	}
}

func TestH_Users(t *testing.T) {
	users := New([]User{{"anna", "1"}, {"ben", "2"}})
	anna, ben, office := make(closer), make(closer), make(closer)
	enter := func(name string, otherwise bool, conn closer) bool {
		_, loaded := users.Enter(name, otherwise, conn, nil)
		return loaded
	}
	require.True(t, enter("anna", false, anna))
	require.True(t, enter("ben", false, ben))
	require.False(t, enter("", false, make(closer)), "an address of nobody")
	require.True(t, enter("anna", true, office), "a certificate with the name of a user")

	next := []User{{"ben", "2"}, {"cleo", "3"}}
	require.True(t, users.CanTake(next))
	inBetween := make(closer)
	users.Update(next, func() []string {
		require.True(t, enter("cleo", false, make(closer)), "the library lets her in from now on")
		require.False(t, enter("anna", false, make(closer)))
		require.Equal(t, tun.ActionDrop, users.EnterFlow("anna", false, tun.FlowVerdict{}).Action)
		return nil
	})
	require.True(t, anna.closed())
	require.False(t, ben.closed())
	require.False(t, office.closed())

	users.Update(next, func() []string {
		require.True(t, enter("ben", false, inBetween))
		return []string{"ben"} // his address is another's now
	})
	require.True(t, ben.closed())
	require.True(t, inBetween.closed())
}

// A list that does not say who somebody is cannot change, and lets everybody in, as before.
func TestH_UsersThatCannotChange(t *testing.T) {
	good := []User{{"anna", "1"}}
	for _, list := range [][]User{nil, {{"", "1"}}, {{"anna", "1"}, {"anna", "2"}}} {
		users := New(list)
		require.False(t, users.CanTake(good))
		require.False(t, New(good).CanTake(list))
		_, loaded := users.Enter("anybody", false, make(closer), nil)
		require.True(t, loaded)
		require.Equal(t, tun.ActionAccept, users.EnterFlow("anybody", false, tun.FlowVerdict{Action: tun.ActionAccept}).Action)
	}
}
