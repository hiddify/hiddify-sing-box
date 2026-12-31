package inbound

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing/common/auth"

	"github.com/stretchr/testify/require"
)

type hTestConn chan struct{}

func (c hTestConn) Close() error {
	close(c)
	return nil
}

func hIsClosed(c hTestConn) bool {
	select {
	case <-c:
		return true
	case <-time.After(50 * time.Millisecond):
		return false
	}
}

func TestH_Users(t *testing.T) {
	users, numbers := NewUsers([]string{"anna", "ben"}, []string{"1", "2"})
	require.Equal(t, []int{0, 1}, numbers)
	anna, ben := make(hTestConn), make(hTestConn)
	name, _, loaded := users.Enter(0, anna, nil)
	require.True(t, loaded)
	require.Equal(t, "anna", name)
	var ended bool
	_, leave, loaded := users.Enter(1, ben, func(error) { ended = true })
	require.True(t, loaded)

	// a list that is not applied changes nothing for those who are there
	_, _ = users.Update([]string{"cleo"}, []string{"3"})
	_, loaded = users.Find("ben", "2")
	require.True(t, loaded)
	require.False(t, hIsClosed(ben))

	numbers, apply := users.Update([]string{"cleo", "ben"}, []string{"3", "2"})
	require.Equal(t, 1, numbers[1], "ben keeps his number")
	require.NotContains(t, []int{0, 1}, numbers[0], "nobody gets the number of another")
	_, _, loaded = users.Enter(0, make(hTestConn), nil)
	require.True(t, loaded, "anna is there until the list is applied")
	apply()
	require.True(t, hIsClosed(anna))
	require.False(t, hIsClosed(ben))
	_, _, loaded = users.Enter(0, make(hTestConn), nil)
	require.False(t, loaded, "anna's old session")
	require.Len(t, users.users, 2)

	require.Equal(t, 1, users.Count())
	leave(nil)
	require.True(t, ended)
	require.Zero(t, users.Count())

	// another secret is another user, and who comes back is a new one
	again, apply := users.Update([]string{"ben", "anna"}, []string{"4", "1"})
	apply()
	require.NotContains(t, []int{0, 1, numbers[0]}, again[0])
	require.NotContains(t, []int{0, 1, numbers[0]}, again[1])
	_, loaded = users.Find("ben", "2")
	require.False(t, loaded)
}

// Users without a name, or with the same one, are still different users.
func TestH_UsersWithoutNames(t *testing.T) {
	users, numbers := NewUsers([]string{"", ""}, []string{"1", "2"})
	first, second := make(hTestConn), make(hTestConn)
	users.Enter(numbers[0], first, nil)
	users.Enter(numbers[1], second, nil)
	_, apply := users.Update([]string{""}, []string{"2"})
	apply()
	require.True(t, hIsClosed(first))
	require.False(t, hIsClosed(second))
}

// With another name and the same secret it is the same user: the session goes on, and what is open in it ends.
func TestH_UsersWithAnotherName(t *testing.T) {
	users, numbers := NewUsers([]string{"anna", "ben"}, []string{"1", "2"})
	anna, ben := make(hTestConn), make(hTestConn)
	users.Enter(numbers[0], anna, nil)
	users.Enter(numbers[1], ben, nil)
	again, apply := users.Update([]string{"ben", "anna.vip", "anna.too"}, []string{"2", "1", "1"})
	require.Equal(t, numbers[1], again[0])
	require.Equal(t, numbers[0], again[1])
	require.NotContains(t, numbers, again[2])
	name, _, _ := users.Enter(numbers[0], make(hTestConn), nil)
	require.Equal(t, "anna", name, "until the list is applied")
	apply()
	require.True(t, hIsClosed(anna))
	require.False(t, hIsClosed(ben))
	name, _, loaded := users.Enter(numbers[0], make(hTestConn), nil)
	require.True(t, loaded, "the session goes on")
	require.Equal(t, "anna.vip", name)
	_, loaded = users.Find("anna", "1")
	require.False(t, loaded)

	// without a secret nobody can say that it is the same one
	users, numbers = NewUsers([]string{"anna"}, []string{""})
	again, _ = users.Update([]string{"ben"}, []string{""})
	require.NotEqual(t, numbers, again)
}

// Where the name is a part of the login, a new user with the same password is not the one who is gone.
func TestH_UsersByName(t *testing.T) {
	users, _ := NewUsersByName([]string{"anna"}, []string{"1"})
	numbers, apply := users.Update([]string{"cleo"}, []string{"1"})
	apply()
	require.NotEqual(t, 0, numbers[0])
	_, _, loaded := users.Enter(0, make(hTestConn), nil)
	require.False(t, loaded, "anna's login goes on as cleo")
}

// An inbound with users may have one without as its detour, which gets the same context.
func TestH_LoginOfAnotherInbound(t *testing.T) {
	outer, inner := NewLogins([]auth.User{{Username: "anna", Password: "1"}}), NewLogins(nil)
	ctx, _ := outer.Authenticator(auth.ContextWithUser(context.Background(), "anna"))
	name, _, loaded := outer.Enter(ctx, make(hTestConn), nil)
	require.True(t, loaded)
	require.Equal(t, "anna", name)
	ctx, authenticator := inner.Authenticator(ctx)
	require.Nil(t, authenticator)
	_, _, loaded = inner.Enter(ctx, make(hTestConn), nil)
	require.True(t, loaded, "it has no users to refuse")
}
