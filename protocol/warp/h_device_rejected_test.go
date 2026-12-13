package warp

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// hRejectEndpoint is an endpoint running on a pooled MASQUE device, whose API check answers with
// problem and known.
func hRejectEndpoint(t *testing.T, profileOptions option.WARPProfile, problem string, known bool) (*WARPEndpoint, *warpProfile, *atomic.Int32) {
	cache := &hFakeCacheFile{store: map[string]*adapter.SavedBinary{}}
	ctx := service.ContextWith[adapter.CacheFile](hTestContext(t), cache)
	ep := hNewWARP(t, ctx, option.WARPEndpointOptions{Profile: profileOptions})
	profile := &warpProfile{Kind: kindMASQUE, ID: "pooled", Token: "token", MASQUE: []byte(`{}`)}
	ep.profiles.add(profile)
	ep.profile = profile
	checks := new(atomic.Int32)
	ep.checkProfileWith = func(*warpProfile) (string, bool) {
		checks.Add(1)
		return problem, known
	}
	ep.registerWith = func(string) (*warpProfile, error) { return nil, errors.New("no API in tests") }
	t.Cleanup(func() { _ = ep.Close() })
	return ep, profile, checks
}

var errHRefused = errors.New("tls: unknown certificate")

func TestH_PooledMASQUERejectRetiresGoneDevice(t *testing.T) {
	ep, profile, checks := hRejectEndpoint(t, option.WARPProfile{}, "the device is no longer registered", true)
	require.True(t, ep.pooledDeviceRejected(profile, errHRefused), "checked at once, before healthAfter")
	require.Eventually(t, func() bool { return ep.profiles.isRetired("pooled") }, 3*time.Second, 10*time.Millisecond)
	require.Equal(t, int32(1), checks.Load())
}

func TestH_PooledMASQUERejectKeepsDeviceWhenAPIUnreachable(t *testing.T) {
	ep, profile, checks := hRejectEndpoint(t, option.WARPProfile{}, "", false)
	require.True(t, ep.pooledDeviceRejected(profile, errHRefused))
	require.Eventually(t, func() bool { return checks.Load() == 1 }, 3*time.Second, 10*time.Millisecond)
	require.False(t, ep.pooledDeviceRejected(profile, errHRefused), "a second rejection within the interval asks nothing")
	time.Sleep(50 * time.Millisecond)
	require.Equal(t, int32(1), checks.Load())
	require.False(t, ep.profiles.isRetired("pooled"))
	require.Same(t, profile, ep.currentProfile())

	// after reject_check_interval it is asked again
	ep, profile, checks = hRejectEndpoint(t, option.WARPProfile{RejectCheckInterval: badoption.Duration(20 * time.Millisecond)}, "", true)
	require.True(t, ep.pooledDeviceRejected(profile, errHRefused))
	time.Sleep(40 * time.Millisecond)
	require.True(t, ep.pooledDeviceRejected(profile, errHRefused))
	require.Eventually(t, func() bool { return checks.Load() == 2 }, 3*time.Second, 10*time.Millisecond)
	require.False(t, ep.profiles.isRetired("pooled"), "fine by the API: kept")
}

func TestH_CheckOnRejectFalseLeavesOldBehaviour(t *testing.T) {
	off := false
	ep, profile, checks := hRejectEndpoint(t, option.WARPProfile{CheckOnReject: &off}, "gone", true)
	require.False(t, ep.pooledDeviceRejected(profile, errHRefused))
	inline := &warpProfile{Kind: kindMASQUE, ID: "link", inline: true}
	ep, _, checks2 := hRejectEndpoint(t, option.WARPProfile{}, "gone", true)
	require.False(t, ep.pooledDeviceRejected(inline, errHRefused), "a link device has its own handling")
	time.Sleep(50 * time.Millisecond)
	require.Zero(t, checks.Load())
	require.Zero(t, checks2.Load())
}
