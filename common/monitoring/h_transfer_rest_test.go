package monitoring

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

func startRestingMonitor(t *testing.T, url, endpoint string, rest float64, timeout time.Duration, members ...adapter.Outbound) *OutboundMonitoring {
	t.Helper()
	group := &fakeGroup{fakeOutbound: fakeOutbound{tag: "grp"}}
	for _, member := range members {
		group.all = append(group.all, member.Tag())
	}
	m := newTestMonitor(t, nil, option.MonitoringOptions{
		Interval:       badoption.Duration(time.Hour),
		URLs:           []string{url},
		URLTestTimeout: badoption.Duration(time.Second),
		TransferCheck: &option.TransferCheckOptions{
			Endpoints:     []string{endpoint},
			UploadBytes:   64 << 10,
			DownloadBytes: 64 << 10,
			Timeout:       badoption.Duration(timeout),
			Concurrency:   1,
			Rest:          rest,
		},
	}, append(members, group)...)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	require.NoError(t, htest.Start(m, adapter.StartStatePostStart))
	return m
}

// Between two outbounds the line is left to the user, for rest times as long as the transfers took; nothing
// is waited for after the last one.
func TestH_MonitoringTransferRests(t *testing.T) {
	const took = 60 * time.Millisecond
	for _, rest := range []float64{0, 2} {
		var access sync.Mutex
		var starts, ends []time.Time
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/__up":
				access.Lock()
				starts = append(starts, time.Now())
				access.Unlock()
				io.Copy(io.Discard, r.Body)
			case "/__down":
				time.Sleep(took)
				size, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
				w.Write(make([]byte, size))
				access.Lock()
				ends = append(ends, time.Now())
				access.Unlock()
			default:
				time.Sleep(3 * time.Millisecond)
				w.WriteHeader(http.StatusNoContent)
			}
		}))
		address := M.ParseSocksaddr(server.Listener.Addr().String())
		m := startRestingMonitor(t, server.URL+"/generate_204", server.URL, rest, 5*time.Second,
			&fakeOutbound{tag: "a", dial: dialTo(address, nil)},
			&fakeOutbound{tag: "b", dial: dialTo(address, nil)},
			&fakeOutbound{tag: "c", dial: dialTo(address, nil)})
		require.Eventually(t, func() bool {
			access.Lock()
			defer access.Unlock()
			return len(ends) == 3 && !m.cycleRunning.Load()
		}, 5*time.Second, time.Millisecond)
		over := time.Now()
		access.Lock()
		for i := range 2 {
			pause := starts[i+1].Sub(ends[i])
			if rest == 0 {
				require.Less(t, pause, took, "one after the other")
			} else {
				require.GreaterOrEqual(t, pause, 2*took)
			}
		}
		require.Less(t, over.Sub(ends[2]), took, "the check is over with the last one")
		access.Unlock()
		for _, tag := range []string{"a", "b", "c"} {
			require.NotNil(t, transferOf(m, tag))
			require.True(t, *transferOf(m, tag), tag)
			require.Less(t, m.getUrlTest(tag).TransferTime, uint32(2*took/time.Millisecond), "the wait is no part of its time")
		}
		server.Close()
	}
}

// A wait is as long as the line was busy, which is no longer than the fastest outbound of the check took: the others
// were held up by their servers. One that moved nothing is not waited for, and all the waits take one interval at
// most, shared among the ones still to come.
func TestH_MonitoringTransferRestShares(t *testing.T) {
	m := newTestMonitor(t, nil, option.MonitoringOptions{Interval: badoption.Duration(time.Minute)})
	rest := m.newTransferRest(&transferPlan{rest: 2}, 6)
	rest.begins()
	require.Equal(t, 6*time.Second, rest.after(3*time.Second, true))
	rest.begins()
	require.Zero(t, rest.after(0, false), "it moved nothing")
	rest.begins()
	require.Equal(t, 6*time.Second, rest.after(9*time.Second, true), "its server is slow, the line is not")
	rest.begins()
	require.Equal(t, 2*time.Second, rest.after(time.Second, true), "the fastest until now")
	rest.begins()
	require.Equal(t, 2*time.Second, rest.after(10*time.Second, false), "too slow for the timeout: no more of the line")
	rest.begins()
	require.Zero(t, rest.after(5*time.Second, true), "nobody is left to wait")

	rest = m.newTransferRest(&transferPlan{rest: 2}, 4)
	rest.begins()
	require.Equal(t, 20*time.Second, rest.after(20*time.Second, false), "three are to come: a third of the interval")
	rest.begins()
	require.Equal(t, 20*time.Second, rest.after(20*time.Second, false), "a line that carries none in time is busy all the same")

	rest = m.newTransferRest(&transferPlan{}, 4)
	rest.begins()
	require.Zero(t, rest.after(20*time.Second, true), "off")
}

// Transfers that stalled kept the line busy until their last byte only.
func TestH_MonitoringTransferBusyUntilTheLastByte(t *testing.T) {
	near, far := net.Pipe()
	go io.Copy(io.Discard, far)
	dialer := newMovingDialer(&fakeOutbound{tag: "a", dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) { return near, nil }})
	require.Zero(t, dialer.busy())
	conn, err := dialer.DialContext(context.Background(), "tcp", M.Socksaddr{})
	require.NoError(t, err)
	time.Sleep(20 * time.Millisecond)
	_, err = conn.Write([]byte("x"))
	require.NoError(t, err)
	busy := dialer.busy()
	require.GreaterOrEqual(t, busy, 20*time.Millisecond)
	conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	_, err = conn.Read(make([]byte, 1))
	require.Error(t, err, "it stalls")
	require.Equal(t, busy, dialer.busy())
	conn.Close()
}

// A check ends at once when what it learns is not wanted any more, however long it could still take: at a
// network change the outbounds are tested again without waiting for it. It went on through every candidate,
// up to its timeout for each.
func TestH_MonitoringTransferCheckStops(t *testing.T) {
	for name, stop := range map[string]func(m *OutboundMonitoring){
		"network reset": func(m *OutboundMonitoring) { m.InterfaceUpdated(context.Background()) },
		"turned off": func(m *OutboundMonitoring) {
			m.SetSchedule(option.MonitoringOptions{Interval: badoption.Duration(time.Hour)})
		},
		"device sleeps": func(m *OutboundMonitoring) { m.pause.DevicePause() },
		"tested again":  func(m *OutboundMonitoring) { m.retestAll() },
	} {
		t.Run(name, func(t *testing.T) {
			url, endpoint, address, started := notifyingTransferServer(t)
			m := startRestingMonitor(t, url, endpoint, 0, time.Minute,
				&fakeOutbound{tag: "a", dial: stallingDial(address)}, &fakeOutbound{tag: "b", dial: stallingDial(address)})
			select {
			case <-started:
			case <-time.After(10 * time.Second):
				t.Fatal("the transfer check did not start")
			}
			require.True(t, m.cycleRunning.Load())
			require.EqualValues(t, 1, m.cycleSeq.Load())
			stop(m)
			require.Eventually(t, func() bool {
				return m.cycleSeq.Load() >= 2 || name != "tested again" && !m.cycleRunning.Load()
			}, 3*time.Second, 5*time.Millisecond, "the check still runs")
			require.Nil(t, transferOf(m, "a"), "nothing is recorded")
			require.Nil(t, transferOf(m, "b"), "nothing is recorded")
		})
	}
}

// A cycle that ends after the device fell asleep starts no check.
func TestH_MonitoringTransferCheckNotInSleep(t *testing.T) {
	url, endpoint, address, started := notifyingTransferServer(t)
	m := startRestingMonitor(t, url, endpoint, 0, time.Minute, &fakeOutbound{tag: "a", dial: func(ctx context.Context, network string, to M.Socksaddr) (net.Conn, error) {
		time.Sleep(200 * time.Millisecond)
		return dialTo(address, nil)(ctx, network, to)
	}})
	require.Eventually(t, m.cycleRunning.Load, 5*time.Second, time.Millisecond)
	m.pause.DevicePause()
	require.Eventually(t, func() bool { return !m.cycleRunning.Load() }, 5*time.Second, 5*time.Millisecond)
	select {
	case <-started:
		t.Fatal("the check ran while the device slept")
	default:
	}
	m.pause.DeviceWake()
	m.retestAll()
	require.Eventually(t, func() bool { return transferOf(m, "a") != nil }, 5*time.Second, 5*time.Millisecond, "the next cycle after the wake checks")
}
