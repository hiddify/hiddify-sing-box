package transport

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// hUDPServer answers the queries that answer lets through, and counts them all.
func hUDPServer(t *testing.T, answer func(count int32, query *mDNS.Msg) bool) (*UDPTransport, *atomic.Int32) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	received := new(atomic.Int32)
	go func() {
		buffer := make([]byte, 4096)
		for {
			n, client, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			query := new(mDNS.Msg)
			if query.Unpack(buffer[:n]) != nil {
				continue
			}
			if answer(received.Add(1), query) {
				content, _ := new(mDNS.Msg).SetReply(query).Pack()
				_, _ = conn.WriteTo(content, client)
			}
		}
	}()
	transport := NewUDPRaw(log.NewNOPFactory().Logger(), dns.TransportAdapter{}, N.SystemDialer, M.SocksaddrFromNet(conn.LocalAddr()))
	t.Cleanup(func() { transport.multiplexer.Close() })
	return transport, received
}

func hQuestion(name string) *mDNS.Msg {
	return new(mDNS.Msg).SetQuestion(name, mDNS.TypeA)
}

func hFastRetransmit(t *testing.T) {
	interval := udpRetransmitInterval
	udpRetransmitInterval = 30 * time.Millisecond
	t.Cleanup(func() { udpRetransmitInterval = interval })
}

// A lost query is sent again, and its answer comes long before the timeout.
func TestH_UDPQueryIsSentAgain(t *testing.T) {
	hFastRetransmit(t)
	transport, _ := hUDPServer(t, func(count int32, _ *mDNS.Msg) bool { return count == 3 })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	response, err := transport.Exchange(ctx, hQuestion("example.com."))
	require.NoError(t, err)
	require.Equal(t, "example.com.", response.Question[0].Name)
}

// An answered query goes out once, an unanswered one four times and ends with its deadline.
func TestH_UDPQueryRetransmitLimit(t *testing.T) {
	hFastRetransmit(t)
	transport, received := hUDPServer(t, func(_ int32, query *mDNS.Msg) bool { return query.Question[0].Name == "answered." })
	_, err := transport.Exchange(context.Background(), hQuestion("answered."))
	require.NoError(t, err)
	time.Sleep(100 * time.Millisecond)
	require.EqualValues(t, 1, received.Load())
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	_, err = transport.Exchange(ctx, hQuestion("silent."))
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.EqualValues(t, 1+1+udpRetransmitLimit, received.Load())
}

// A query under way survives a reset of the connections, as another query's larger EDNS0 size does.
func TestH_UDPQuerySurvivesReset(t *testing.T) {
	reached := make(chan struct{}, 4)
	transport, _ := hUDPServer(t, func(count int32, _ *mDNS.Msg) bool { reached <- struct{}{}; return count > 1 })
	result := make(chan error, 1)
	transport.ExchangeAsync(context.Background(), hQuestion("example.com."), func(_ *mDNS.Msg, err error) { result <- err })
	<-reached
	start := time.Now()
	transport.Reset()
	require.NoError(t, <-result)
	require.Less(t, time.Since(start), udpRetransmitInterval)
	require.NoError(t, transport.multiplexer.Close())
	_, err := transport.Exchange(context.Background(), hQuestion("example.com."))
	require.ErrorIs(t, err, net.ErrClosed)
}
