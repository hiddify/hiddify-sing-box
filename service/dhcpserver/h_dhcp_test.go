package dhcpserver

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/stretchr/testify/require"
)

func testHandler(t *testing.T, address string, maxClients uint16) *handler {
	p, err := newPool(option.DHCPServerServiceOptions{Address: netip.MustParsePrefix(address), MaxClients: maxClients})
	require.NoError(t, err)
	return &handler{logger: logger.NOP(), pool: p, mask: net.CIDRMask(24, 32), dns: []net.IP{p.self.AsSlice()}, leaseTime: time.Hour}
}

func testMAC(i int) net.HardwareAddr {
	return net.HardwareAddr{2, 0, 0, 0, byte(i >> 8), byte(i)}
}

func join(t *testing.T, h *handler, mac net.HardwareAddr, now time.Time) netip.Addr {
	discover, err := dhcpv4.NewDiscovery(mac)
	require.NoError(t, err)
	offer, err := h.handle(discover, now)
	if offer == nil {
		require.Error(t, err)
		return netip.Addr{}
	}
	require.Equal(t, dhcpv4.MessageTypeOffer, offer.MessageType())
	request, err := dhcpv4.NewRequestFromOffer(offer)
	require.NoError(t, err)
	ack, err := h.handle(request, now)
	require.NoError(t, err)
	require.Equal(t, dhcpv4.MessageTypeAck, ack.MessageType())
	require.Equal(t, offer.YourIPAddr.String(), ack.YourIPAddr.String())
	require.Equal(t, h.pool.self.String(), ack.Router()[0].String())
	require.Equal(t, h.pool.self.String(), ack.DNS()[0].String())
	require.Equal(t, "ffffff00", ack.SubnetMask().String())
	require.Equal(t, time.Hour, ack.IPAddressLeaseTime(0))
	return addressOf(ack.YourIPAddr)
}

func TestH_DHCPHundredDevices(t *testing.T) {
	h := testHandler(t, "192.168.200.1/24", 0)
	now := time.Now()
	given := map[netip.Addr]bool{}
	for i := range 100 {
		address := join(t, h, testMAC(i), now)
		require.True(t, netip.MustParsePrefix("192.168.200.0/24").Contains(address))
		require.NotEqual(t, h.pool.self, address)
		require.False(t, given[address], "%s given twice", address)
		given[address] = true
	}
	require.False(t, join(t, h, testMAC(100), now).IsValid(), "the 101st device gets none")
	first := h.pool.clients[macAddress(testMAC(0))]
	require.Equal(t, first, join(t, h, testMAC(0), now.Add(time.Minute)), "a device keeps its address")
	// the leases but that of device 0 have run out
	require.True(t, join(t, h, testMAC(100), now.Add(time.Hour+30*time.Second)).IsValid())
	require.Equal(t, first, h.pool.clients[macAddress(testMAC(0))])
}

func TestH_DHCPAfterRestart(t *testing.T) {
	now := time.Now()
	h := testHandler(t, "192.168.200.1/24", 100)
	address := join(t, h, testMAC(7), now)
	restarted := testHandler(t, "192.168.200.1/24", 100)
	require.Equal(t, address, join(t, restarted, testMAC(7), now), "the same address for the same device")

	// a device that renews an address this server did not give since it started
	restarted = testHandler(t, "192.168.200.1/24", 100)
	renew, err := dhcpv4.New(dhcpv4.WithHwAddr(testMAC(8)), dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest), dhcpv4.WithClientIP(net.IPv4(192, 168, 200, 50)))
	require.NoError(t, err)
	reply, err := restarted.handle(renew, now)
	require.NoError(t, err)
	require.Equal(t, dhcpv4.MessageTypeAck, reply.MessageType())
	require.Equal(t, "192.168.200.50:68", destinationOf(renew, reply).String())

	// an address of another network, or of another device, is refused, and it asks again
	for _, ip := range []net.IP{net.IPv4(192, 168, 1, 5), net.IPv4(192, 168, 200, 50), net.IPv4(192, 168, 200, 1)} {
		wrong, err := dhcpv4.New(dhcpv4.WithHwAddr(testMAC(9)), dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest), dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(ip)))
		require.NoError(t, err)
		reply, err = restarted.handle(wrong, now)
		require.NoError(t, err)
		require.Equal(t, dhcpv4.MessageTypeNak, reply.MessageType(), ip)
		require.Equal(t, "255.255.255.255:68", destinationOf(wrong, reply).String())
	}
}

func TestH_DHCPDeclineAndRelease(t *testing.T) {
	now := time.Now()
	h := testHandler(t, "192.168.200.1/24", 2)
	message := func(kind dhcpv4.MessageType, mac net.HardwareAddr, address netip.Addr) {
		m, err := dhcpv4.New(dhcpv4.WithHwAddr(mac), dhcpv4.WithMessageType(kind), dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(address.AsSlice())))
		require.NoError(t, err)
		reply, err := h.handle(m, now)
		require.NoError(t, err)
		require.Nil(t, reply)
	}
	first := join(t, h, testMAC(1), now)
	message(dhcpv4.MessageTypeDecline, testMAC(2), first)
	require.Equal(t, first, join(t, h, testMAC(1), now), "a device can not decline the address of another")
	message(dhcpv4.MessageTypeDecline, testMAC(1), first)
	second := join(t, h, testMAC(1), now)
	require.NotEqual(t, first, second)
	require.False(t, join(t, h, testMAC(2), now).IsValid(), "the declined address rests")
	message(dhcpv4.MessageTypeRelease, testMAC(1), second)
	require.Equal(t, second, join(t, h, testMAC(2), now))
}

func TestH_DHCPOptions(t *testing.T) {
	for address, maxClients := range map[string]uint16{
		"192.168.200.0/24": 0, "192.168.200.255/24": 0, "192.168.200.1/32": 0, "fd00::1/64": 0, "192.168.200.200/24": 100, "192.168.200.1/30": 5,
	} {
		_, err := newPool(option.DHCPServerServiceOptions{Address: netip.MustParsePrefix(address), MaxClients: maxClients})
		require.Error(t, err, address)
	}
	_, err := newPool(option.DHCPServerServiceOptions{})
	require.Error(t, err)
	p, err := newPool(option.DHCPServerServiceOptions{Address: netip.MustParsePrefix("192.168.200.1/30")})
	require.NoError(t, err)
	require.EqualValues(t, 1, p.size)
}
