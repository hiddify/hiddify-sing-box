package transport

import (
	"context"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func hTimedExchange(group *GroupTransport, limit time.Duration) (*mDNS.Msg, time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	start := time.Now()
	response, err := group.Exchange(ctx, new(mDNS.Msg).SetQuestion("example.com.", mDNS.TypeA))
	return response, time.Since(start), err
}

// The UDP, TCP and TLS of a blocked address are silent. The address behind them is asked in time
// for a URL test's five seconds, and once they have ended silent the next query goes to it at once.
func TestH_GroupSequentialSilentAddress(t *testing.T) {
	good := hMember("good", hReply("5.5.5.5"))
	silent := []*hGroupMember{hMember("udp", hHang), hMember("tcp", hHang), hMember("tls", hHang)}
	group := hNewGroup(t, option.GroupDNSServerOptions{Mode: C.DNSGroupModeSequential}, silent[0], silent[1], silent[2], good)
	response, took, err := hTimedExchange(group, 5*time.Second)
	require.NoError(t, err)
	require.Equal(t, []string{"5.5.5.5"}, hAnswerIPs(response))
	require.Less(t, took, 3*time.Second)
	require.Eventually(t, func() bool { return group.sequential.score("good") == 1 }, 5*time.Second, 10*time.Millisecond)
	for _, member := range silent {
		require.Equal(t, -1, group.sequential.score(member.tag), member.tag)
	}
	_, took, err = hTimedExchange(group, 5*time.Second)
	require.NoError(t, err)
	require.Less(t, took, sequentialHedgeDelay/2, "the group learnt which server answers")
	require.EqualValues(t, 1, silent[0].calls.Load())
}

// A server that is only slow keeps its place: the one behind it answers this query, and gains
// nothing over the server the user chose.
func TestH_GroupSequentialSlowServerKeepsItsPlace(t *testing.T) {
	chosen := hMember("chosen", hDelayed(900*time.Millisecond, hReply("1.1.1.1")))
	fallback := hMember("fallback", hReply("2.2.2.2"))
	group := hNewGroup(t, option.GroupDNSServerOptions{Mode: C.DNSGroupModeSequential}, chosen, fallback)
	response, took, err := hTimedExchange(group, 5*time.Second)
	require.NoError(t, err)
	require.Equal(t, []string{"2.2.2.2"}, hAnswerIPs(response))
	require.Less(t, took, 900*time.Millisecond)
	time.Sleep(time.Second)
	require.Equal(t, []string{"chosen", "fallback"}, group.sequential.order([]string{"chosen", "fallback"}))
	require.Equal(t, 0, group.sequential.score("fallback"))
}

// A query that runs out of time teaches the group too: the servers asked end on their own time.
func TestH_GroupSequentialLearnsAfterTheQuery(t *testing.T) {
	failing := hMember("failing", hFail(hErrMember))
	slow := hMember("slow", hDelayed(300*time.Millisecond, hReply("2.2.2.2")))
	group := hNewGroup(t, option.GroupDNSServerOptions{Mode: C.DNSGroupModeSequential, MemberTimeout: 0}, failing, slow)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel) // the test was given up, not timed out
	_, err := group.Exchange(ctx, new(mDNS.Msg).SetQuestion("example.com.", mDNS.TypeA))
	require.ErrorIs(t, err, context.Canceled)
	require.Eventually(t, func() bool {
		return group.sequential.score("slow") == 1 && group.sequential.score("failing") == -1
	}, 2*time.Second, 10*time.Millisecond)
}

// What a query of the network before taught is dropped.
func TestH_GroupSequentialResetDuringAQuery(t *testing.T) {
	silent := hMember("silent", hHang)
	good := hMember("good", hReply("5.5.5.5"))
	group := hNewGroup(t, option.GroupDNSServerOptions{Mode: C.DNSGroupModeSequential}, silent, good)
	_, _, err := hTimedExchange(group, 2*time.Second)
	require.NoError(t, err)
	group.Reset()
	time.Sleep(2 * time.Second)
	require.Zero(t, group.sequential.score("silent"))
	require.Zero(t, group.sequential.score("good"))
}
