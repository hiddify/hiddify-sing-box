package dnstt

import (
	"net"
	"testing"
	"time"

	dnstt "github.com/net2share/vaydns/client"
	"github.com/stretchr/testify/require"
)

func hResolverSocket(t *testing.T) net.PacketConn {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	return conn
}

// The queries of a tunnel over several resolvers go to each in turn, and hardly to one that does not
// answer; the answers of all come back.
func TestH_DnsttResolverGroup(t *testing.T) {
	answering, silent := hResolverSocket(t), hResolverSocket(t)
	counts := make(chan int, 1)
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, addr, err := answering.ReadFrom(buffer)
			if err != nil {
				return
			}
			buffer[2] |= 0x80
			_, _ = answering.WriteTo(buffer[:n], addr)
		}
	}()
	go func() {
		buffer, count := make([]byte, 1500), 0
		for {
			_ = silent.SetReadDeadline(time.Now().Add(time.Second))
			if _, _, err := silent.ReadFrom(buffer); err != nil {
				counts <- count
				return
			}
			count++
		}
	}()
	var resolvers []dnstt.Resolver
	for _, conn := range []net.PacketConn{answering, silent} {
		resolvers = append(resolvers, dnstt.Resolver{
			ResolverType: dnstt.ResolverTypeUDP, ResolverAddr: conn.LocalAddr().String(),
			UDPAcceptErrors: true, UDPTimeout: 20 * time.Millisecond,
		})
	}
	require.Nil(t, tunnelResolver(resolvers[:1]).Open)
	group, err := tunnelResolver(resolvers).Open(t.Context())
	require.NoError(t, err)
	options := validOptions()
	options.RecordType = "txt"
	const queries = 300
	received := make(chan int, queries)
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, _, err := group.ReadFrom(buffer)
			if err != nil {
				close(received)
				return
			}
			received <- n
		}
	}()
	for range queries {
		polls, err := pollQueries(options)
		require.NoError(t, err)
		wire, err := polls[0].Pack()
		require.NoError(t, err)
		_, err = group.WriteTo(wire, nil)
		require.NoError(t, err)
		time.Sleep(2 * time.Millisecond)
	}
	count := <-counts
	require.Greater(t, count, 20)
	require.Less(t, count, 100, "a silent resolver keeps its share")
	require.Greater(t, len(received), queries*6/10)
	require.NoError(t, group.Close())
	hSoon(t, "the reader", func() {
		for range received {
		}
	})
	_, err = group.WriteTo(nil, nil)
	_ = err // either: the members end on their own
}
