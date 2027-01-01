package route

import (
	"context"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// A Chromium ClientHello for google.com in two Initial packets, and a whole one for www.google.com
// (the samples of common/sniff).
const (
	hHelloFirst  = "c30000000108f40d654cc09b27f5000044d08a94548e57e43cc5483f129986187c432d58d46674830442988f869566a6e31e2ae37c9f7acbf61cc81621594fab0b3dfdc1635460b32389563dc8e74006315661cd22694114612973c1c45910621713a48b375854f095e8a77ccf3afa64e972f0f7f7002f50e0b014b1b146ea47c07fb20b73ad5587872b51a0b3fafdf1c4cf4fe6f8b112142392efa25d993abe2f42582be145148bdfe12edcd96c3655b65a4781b093e5594ba8e3ae5320f12e8314fc3ca374128cc43381046c322b964681ed4395c813b28534505118201459665a44b8f0abead877de322e9040631d20b05f15b81fa7ff785d4041aecc37c7e2ccdc5d1532787ce566517e8985fd5c200dbfd1e67bc255efaba94cfc07bb52fea4a90887413b134f2715b5643542aa897c6116486f428d82da64d2a2c1e1bdd40bd592558901a554b003d6966ac5a7b8b9413eddbf6ef21f28386c74981e3ce1d724c341e95494907626659692720c81114ca4acea35a14c402cfa3dc2228446e78dc1b81fa4325cf7e314a9cad6a6bdff33b3351dcba74eb15fae67f1227283aa4cdd64bcadf8f19358333f8549b596f4350297b5c65274565869d497398339947b9d3d064e5b06d39d34b436d8a41c1a3880de10bd26c3b1c5b4e2a49b0d4d07b8d90cd9e92bc611564d19ea8ec33099e92033caf21f5307dbeaa4708b99eb313bff99e2081ac25fd12d6a72e8335e0724f6718fe023cd0ad0d6e6a6309f09c9c391eec2bc08e9c3210a043c08e1759f354c121f6517fff4d6e20711a871e41285d48d930352fddffb92c96ba57df045ce99f8bfdfa8edc0969ce68a51e9fbb4f54b956d9df74a9e4af27ed2b27839bce1cffeca8333c0aaee81a570217442f9029ba8fedb84a2cf4be4d910982d891ea00e816c7fb98e8020e896a9c6fdd9106611da0a99dde18df1b7a8f6327acb1eed9ad93314451e48cb0dfb9571728521ca3db2ac0968159d5622556a55d51a422d11995b650949aaefc5d24c16080446dfc4fbc10353f9f93ce161ab513367bb89ab83988e0630b689e174e27bcfcc31996ee7b0bca909e251b82d69a28fee5a5d662e127508cd19dbbe5097b7d5b62a49203d66764197a527e472e2627e44a93d44177dace9d60e7d0e03305ddf4cfe47cdf2362e14de79ef46a6763ce696cd7854a48d9419a0817507a4713ffd4977b906d4f2b5fb6dbe1bd15bc505d5fea582190bf531a45d5ee026da8918547fd5105f15e5d061c7b0cf80a34990366ed8e91e13c2f0d85e5dad537298808d193cf54b7eaac33f10051f74cb6b75e52f81618c36f03d86aef613ba237a1a793ba1539938a38f62ccaf7bd5f6c5e0ce53cde4012fcf2b758214a0422d2faaa798e86e19d7481b42df2b36a73d287ff28c20cce01ce598771fec16a8f1f00305c06010126013a6c1de9f589b4e79d693717cd88ad1c42a2d99fa96617ba0bc6365b68e21a70ebc447904aa27979e1514433cfd83bfec09f137c747d47582cb63eb28f873fb94cf7a59ff764ddfbb687d79a58bb10f85949269f7f72c611a5e0fbb52adfa298ff060ec2eb7216fd7302ea8fb07798cbb3be25cb53ac8161aac2b5bbcfbcfb01c113d28bd1cb0333fb89ac82a95930f7abded0a2f5a623cc6a1f62bf3f38ef1b81c1e50a634f657dbb6770e4af45879e2fb1e00c742e7b52205c8015b5c0f5b1e40186ff9aa7288ab3e01a51fb87761f9bc6837082af109b39cc9f620"
	hHelloSecond = "c90000000108f40d654cc09b27f5000044d073eb38807026d4088455e650e7ccf750d01a72f15f9bfc8ff40d223499db1a485cff14dbd45b9be118172834dc35dca3cf62f61a1266f40b92faf3d28d67a466cfdca678ddced15cd606d31959cf441828467857b226d1a241847c82c57312cefe68ba5042d929919bcd4403b39e5699fe87dda05df1b3801e048edee792458e9b1a9b1d4039df05847bcee3be567494b5876e3bd4c3220fe9dfdb2c07d77410f907f744251ef15536cc03b267d3668d5b75bc1ad2fe735cd3bb73519dd9f1625a49e17ad27bdeccf706c83b5ea339a0a05dd0072f4a8f162bd29926b4997f05613c6e4b0270b0c02805ca0543f27c1ff8505a5750bdd33529ee73c491050a10c6903f53c1121dbe0380e84c007c8df74a1b02443ed80ba7766aef5549e618d4fd249844ee28565142005369869299e8c3035ecef3d799f6cada8549e75b4ce4cbf4c85ef071fd7ff067b1ca9b5968dc41d13d011f6d7843823bac97acb1eb8ee45883f0f254b5f9bd4c763b67e2d8c70a7618a0ef0de304cf597a485126e09f8b2fd795b394c0b4bc4cd2634c2057970da2c798c5e8af7aed4f76f5e25d04e3f8c9c5a5b150d17e0d4c74229898c69b8dc7b8bcc9d359eb441de75c68fbdebec62fb669dcccfb1aad03e3fa073adb2ccf7bb14cbaf99e307d2c903ee71a8f028102eb510caee7e7397512086a78d1f95635c7d06845b5a708652dc4e5cd61245aae5b3c05b84815d84d367bce9b9e3f6d6b90701ac3679233c14d5ce2a1eff26469c966266dc6284bdb95c9c6158934c413a872ce22101e4163e3293d236b301592ca4ccacc1fd4c37066e79c2d9857c8a2560dcf0b33b19163c4240c471b19907476e7e25c65f7eb37276594a0f6b4c33c340cc3284178f17ac5e34dbe7509db890e4ddfd0540fbf9deb32a0101d24fe58b26c5f81c627db9d6ae59d7a111a3d5d1f6109f4eec0d0234e6d73c73a44f50999462724b51ce0fd8283535d70d9e83872c79c59897407a0736741011ae5c64862eb0712f9e7b07aa1d5418ca3fde8626257c6fe418f3c5479055bb2b0ab4c25f649923fc2a41c79aaa7d0f3af6d8b8cf06f61f0230d09bbb60bb49b9e49cc5973748a6cf7ffdee7804d424f9423c63e7ff22f4bd24e4867636ef9fe8dd37f59941a8a47c27765caa8e875a30b62834f17c569227e5e6ed15d58e05d36e76332befad065a2cd4079e66d5af189b0337624c89b1560c3b1b0befd5c1f20e6de8e3d664b3ac06b3d154b488983e14aa93266f5f8b621d2a9bb7ccce509eb26e025c9c45f7cccc09ce85b3103af0c93ce9822f82ecb168ca3177829afb2ea0da2c380e7b1728add55a5d42632e2290363d4cbe432b67e13691648e1acfab22cf0d551eee857709b428bb78e27a45aff6eca301c02e4d13cf36cc2494fdd1aef8dede6e18febd79dca4c6964d09b91c25a08f0947c76ab5104de9404459c2edf5f4adb9dfd771be83656f77fbbafb1ad3281717066010be8778952495383c9f2cf0a38527228c662a35171c5981731f1af09bab842fe6c3162ad4152a4221f560eb6f9bea66b294ffbd3643da2fe34096da13c246505452540177a2a0a1a69106e5cfc279a4890fc3be2952f26be245f930e6c2d9e7e26ee960481e72b99594a1185b46b94b6436d00ba6c70ffe135d43907c92c6f1c09fb9453f103730714f5700fa4347f9715c774cb04a7218dacc66d9c2fade18b14e684aa7fc9ebda0a28"
	hHelloWhole  = "cb0000000108181e17c387120abc000044d0705b6a3ef9ee37a8d3949a7d393ed078243c2ee2c3627fad1c3f107c117f4f071131ad61848068fcbbe5c65803c147f7f8ec5e2cd77b77beea23ba779d936dccac540f8396400e3190ea35cc2942af4171a04cb14272491920f90124959f44e80143678c0b52f5d31af319aaa589db2f940f004562724d0af40f737e1bb0002a071e6a1dbc9f52c64f070806a5010abed0298053634d9c9126bd7949ae5087998ade762c0ad06691d99c0875a38c601fc1ee77bfc3b8c11381829f2c9bdd022f4499c43ff1d6aee1a0d296861461dda217d22c568b276016ef3929e59d2f7d7ddf7809920fb7dc805641608949f3f8466ab3d37149aac501f0b107d808f3add4acfc657e4a82e2b88e97a6c74a00c419548760ab3414ba13915c78a1ca79dceee8d59fbe299f20b671ac44823218368b2a026baa55170cf549519ac21dbb6d31d248bd339438a4e663bcdca1fe3ae3f045a5dc19b122e9db9d7af9757076666dda4e9ace1c67def77fa14786f0cab3ebf7a270ea6e2b37838318c95779f80c3b8471948d0046c3614b3a13477c939a39a7855d85d13522a45ae0765739cd5eedef87237e824a929983ace27640c6495dbf5a72fa0b96893dc5d28f3988249a57bdb458d460b4a57043de3da750a76b6e5d2259247ca27cd864ea18f0d09aa62ab6eb7c014fb43179b2a1963d170b756cce83eeaebff78a828d025c811848e16ff862a8080d093478cd2208c8ab0803178325bc0d9d6bb25e62fa50c4ad15cf80916da6578796932036c72e43eb480d1e423ed812ac75a97722f8416529b82ba8ee2219c535012282bb17066bd53e78b87a71abdb7ebdb2a7c2766ff8397962e87d0f85485b64b4ee81cc84f99c47f33f2b0872716441992773f59186e38d32dbf5609a6fda94cb928cd25f5a7a3ab736b5a4236b6d5409ab18892c6a4d3480fc2350abfdf0bab1cedb55bdf0760fdb703e6688f4de596254eed4ed3e67eb03d0717b8e15b31e735214e588c87ae36bc6c310e1894b4c15143e4ccf287b2dbc707a946bf9671ae3c574f9486b2c82eec784bba4cbc76113cbe0f97ac8c13cfa38f2925ab9d06887a612ce48280a91d7e074e6caf898d88e2bbf71360899abf48a03f9a70cf2891199f2d63b116f4871af0ebb4f4906792f66cc21d1609f189138532875c129a68c73e7bcd3b5d8100beac1d8ac4b20d94a59ac8df5a5af58a9acb20413eadf97189f5f19ff889155f0c4d37514ec184eb6903967ff38a41fc087abb0f2cad3761d6e3f95f92a09a72f5c065b16e188088b87460241f27ecdb1bc6ece92c8d36b2d68b58d0fb4d4b3c928c579ade8ae5a995833aadd297c30a37f7bc35440fc97070e1b198e0fac00157452177d16d2803b4239997452b4ad3a951173bdec47a033fd7f8a7942accaa9aaa905b3c5a2175e7c3e07c48bf25331727fd69cd1e64d74d8c9d4a6f8f4491adb7bc911505cb19877083d8f21a12475e313fccf57877ff3556318e81ed9145dd9427f2b65275440893035f417481f721c69215af8ae103530cd0a1d35bf2cb5a27628f8d44d7c6f5ec12ce79d0a8333e0eb48771115d0a191304e46b8db19bbe5c40f1c346dde98e76ff5e21ff38d2c34e60cb07766ed529dd6d2cbacd7fbf1ed8a0e6e40decad0ca5021e91552be87c156d3ae2fffef41c65b14ba6d488f2c3227a1ab11ffce0e2dc47723a69da27a67a7f26e1cb13a7103af9b87a8db8e18ea"
)

const hRejectGoogle = `[{"action":"sniff","timeout":"20ms"},{"domain_suffix":["google.com"],"action":"reject"}]`

func hPacketOf(t *testing.T, text string) []byte {
	t.Helper()
	packet, err := hex.DecodeString(text)
	require.NoError(t, err)
	return packet
}

// hQUICConn is a session of the TUN's stack: the packets the app sent, then silence.
type hQUICConn struct {
	net.PacketConn
	access   sync.Mutex
	packets  [][]byte
	deadline time.Time
}

func (c *hQUICConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	c.access.Lock()
	if len(c.packets) > 0 {
		packet := c.packets[0]
		c.packets = c.packets[1:]
		c.access.Unlock()
		_, err := buffer.Write(packet)
		return M.Socksaddr{}, err
	}
	deadline := c.deadline
	c.access.Unlock()
	if deadline.IsZero() {
		return M.Socksaddr{}, net.ErrClosed
	}
	time.Sleep(time.Until(deadline))
	return M.Socksaddr{}, os.ErrDeadlineExceeded
}

func (c *hQUICConn) SetReadDeadline(t time.Time) error {
	c.access.Lock()
	defer c.access.Unlock()
	c.deadline = t
	return nil
}

func (c *hQUICConn) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	buffer.Release()
	return nil
}

func (c *hQUICConn) Close() error { return nil }

func hRefusalRouter(t *testing.T, rules string) *Router {
	t.Helper()
	var options []option.Rule
	require.NoError(t, json.UnmarshalContext(context.Background(), []byte(rules), &options))
	router := hNewTunnelRouter(t, options...)
	router.outbound, router.dns, router.dnsTransport = hNoOutbounds{}, hNoMapping{}, hNoFakeIP{}
	router.network = hNoNetwork{}
	return router
}

type hNoMapping struct{ adapter.DNSRouter }

func (hNoMapping) LookupReverseMapping(netip.Addr) (string, bool) { return "", false }

type hNoNetwork struct{ adapter.NetworkManager }

func (hNoNetwork) Initialize([]adapter.RuleSet) {}

type hNoFakeIP struct{ adapter.DNSTransportManager }

func (hNoFakeIP) FakeIP() adapter.FakeIPTransport { return nil }

// hNoOutbounds has a default outbound that nothing goes through: a connection that gets to it passed
// the rules.
type hNoOutbounds struct{ adapter.OutboundManager }

func (hNoOutbounds) Default() adapter.Outbound { return hPassedOutbound{} }

type hPassedOutbound struct{ adapter.Outbound }

func (hPassedOutbound) Type() string      { return "passed" }
func (hPassedOutbound) Tag() string       { return "passed" }
func (hPassedOutbound) Network() []string { return []string{N.NetworkUDP} }

type hAttempt struct {
	inbound     string
	source      string
	destination string
	packets     []string
}

// hTry routes one session and says whether a rule refused it.
func hTry(t *testing.T, router *Router, attempt hAttempt) error {
	t.Helper()
	metadata := hAttemptMetadata(attempt)
	conn := &hQUICConn{}
	for _, packet := range attempt.packets {
		conn.packets = append(conn.packets, hPacketOf(t, packet))
	}
	passed := &hPassedConnections{}
	router.connection = passed
	_, err := router.routePacketConnection(context.Background(), conn, metadata, nil)
	if R.IsRejected(err) {
		require.False(t, passed.passed)
		return err
	}
	require.NoError(t, err)
	require.True(t, passed.passed)
	return nil
}

type hPassedConnections struct {
	adapter.ConnectionManager
	passed bool
}

func (m *hPassedConnections) NewPacketConnection(_ context.Context, _ N.Dialer, _ N.PacketConn, _ adapter.InboundContext, _ N.CloseHandlerFunc) {
	m.passed = true
}

func hAttemptMetadata(attempt hAttempt) adapter.InboundContext {
	metadata := adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Network:     N.NetworkUDP,
		Source:      M.ParseSocksaddr("172.16.0.1:42804"),
		Destination: M.ParseSocksaddr("142.250.1.100:443"),
	}
	if attempt.inbound != "" {
		metadata.Inbound = attempt.inbound
	}
	if attempt.source != "" {
		metadata.Source = M.ParseSocksaddr(attempt.source)
	}
	if attempt.destination != "" {
		metadata.Destination = M.ParseSocksaddr(attempt.destination)
	}
	return metadata
}

// hElapse moves the memory of the router into the past.
func hElapse(router *Router, d time.Duration) {
	memory := &router.hRefusals
	memory.cleaned = memory.cleaned.Add(-d)
	for key, refusal := range memory.entries {
		refusal.deadline = refusal.deadline.Add(-d)
		memory.entries[key] = refusal
	}
}

var (
	hWholeAttempt = hAttempt{packets: []string{hHelloFirst, hHelloSecond}}
	hPartAttempt  = hAttempt{packets: []string{hHelloFirst}}
)

// Chrome repeats a refused connection with a part of its ClientHello, which has no domain to read.
func TestH_RefusedQUICStaysRefused(t *testing.T) {
	router := hRefusalRouter(t, hRejectGoogle)
	refused := hTry(t, router, hWholeAttempt)
	require.Error(t, refused)
	for _, pause := range []time.Duration{time.Second, 7 * time.Second, 15 * time.Second, 29 * time.Second} {
		hElapse(router, pause)
		repeat := hTry(t, router, hPartAttempt)
		require.Error(t, repeat, "a repeat after %s got through", pause)
	}

	hElapse(router, 31*time.Second)
	forgotten := hTry(t, router, hPartAttempt)
	require.NoError(t, forgotten, "after 30 s of silence the rules decide again")
}

// A whole ClientHello speaks for itself: another site on the same address is not refused, however
// often and soon it comes, as when a server's users share a source.
func TestH_RefusedQUICDoesNotRefuseAnotherSite(t *testing.T) {
	router := hRefusalRouter(t, `[{"action":"sniff","timeout":"20ms"},{"domain":["google.com"],"action":"reject"}]`)
	require.Error(t, hTry(t, router, hWholeAttempt))
	for range 3 {
		require.NoError(t, hTry(t, router, hAttempt{packets: []string{hHelloWhole}}))
	}
	require.Error(t, hTry(t, router, hPartAttempt))
}

// The rules decide on a repeat too: one that allows the site by now, as after a mode change, does.
func TestH_RefusedQUICAsksTheRulesAgain(t *testing.T) {
	router := hRefusalRouter(t, hRejectGoogle)
	require.Error(t, hTry(t, router, hWholeAttempt))
	router.rules = hRefusalRouter(t, `[{"action":"sniff","timeout":"20ms"},{"domain":["youtube.com"],"action":"reject"}]`).rules
	require.NoError(t, hTry(t, router, hPartAttempt))
}

// Only the connection that was refused is: any other source, destination or inbound asks the rules.
func TestH_RefusedQUICIsOneConnection(t *testing.T) {
	router := hRefusalRouter(t, hRejectGoogle)
	refused := hTry(t, router, hWholeAttempt)
	require.Error(t, refused)
	for name, attempt := range map[string]hAttempt{
		"another source port":      {source: "172.16.0.1:42805"},
		"another source address":   {source: "172.16.0.2:42804"},
		"another destination port": {destination: "142.250.1.100:8443"},
		"another destination":      {destination: "142.250.1.101:443"},
		"another inbound":          {inbound: "tun-2"},
	} {
		attempt.packets = hPartAttempt.packets
		other := hTry(t, router, attempt)
		require.NoError(t, other, name)
	}
	mapped := hTry(t, router, hAttempt{source: "[::ffff:172.16.0.1]:42804", destination: "[::ffff:142.250.1.100]:443", packets: hPartAttempt.packets})
	require.Error(t, mapped, "IPv4 in IPv6 is the same address")
}

func TestH_RefusedQUICGetsTheAnswerOfTheRule(t *testing.T) {
	for method, want := range map[string]error{"default": R.ErrReset, "drop": R.ErrDrop} {
		router := hRefusalRouter(t, `[{"action":"sniff","timeout":"20ms"},{"domain_suffix":["google.com"],"action":"reject","method":"`+method+`"}]`)
		hTry(t, router, hWholeAttempt)
		repeat := hTry(t, router, hPartAttempt)
		require.ErrorIs(t, repeat, want)
	}
}

// What is refused before it is known to be QUIC is refused by the same rule again, and not remembered.
func TestH_OtherRefusalsAreNotRemembered(t *testing.T) {
	router := hRefusalRouter(t, `[{"port":443,"action":"reject"}]`)
	refused := hTry(t, router, hWholeAttempt)
	require.Error(t, refused)
	require.Zero(t, router.hRefusals.size.Load())
}

// The early pass of the TUN remembers its refusal too, and leaves a repeat to the full pass.
func TestH_RefusedQUICInPreMatch(t *testing.T) {
	router := hRefusalRouter(t, hRejectGoogle)
	metadata := hAttemptMetadata(hAttempt{})
	whole := hPacketOf(t, hHelloWhole)
	require.Equal(t, adapter.PreMatchReject, router.PreMatch(metadata, whole).Action)
	require.Equal(t, adapter.PreMatchContinue, router.PreMatch(metadata, whole).Action)
	repeat := hTry(t, router, hPartAttempt)
	require.Error(t, repeat)
}

// New rules may allow what the old ones refused.
func TestH_ReloadAllowsWhatWasRefused(t *testing.T) {
	router := hRefusalRouter(t, hRejectGoogle)
	hTry(t, router, hWholeAttempt)
	require.EqualValues(t, 1, router.hRefusals.size.Load())
	require.NoError(t, router.ReloadRules(context.Background(), nil, nil))
	allowed := hTry(t, router, hPartAttempt)
	require.NoError(t, allowed)
}

func TestH_RefusalMemoryIsBounded(t *testing.T) {
	key := func(index int) hRefusalKey {
		return hRefusalKey{"tun-in", netip.AddrPortFrom(netip.MustParseAddr("172.16.0.1"), uint16(index)), netip.MustParseAddrPort("1.1.1.1:443")}
	}
	var memory hRefusalMemory
	start := time.Now()
	for index := range hRefusalLimit + 10 {
		memory.add(key(index), hRefusal{}, start.Add(time.Duration(index)*time.Millisecond))
	}
	now := start.Add(2 * time.Second)
	require.Len(t, memory.entries, hRefusalLimit)
	_, loaded := memory.find(key(9), now)
	require.False(t, loaded, "the oldest go first")
	_, loaded = memory.find(key(10), now)
	require.True(t, loaded)
	memory.find(key(9), now.Add(time.Minute))
	require.Zero(t, memory.size.Load(), "an unused memory empties itself")

	var group sync.WaitGroup
	for worker := range 8 {
		group.Go(func() {
			for index := range 500 {
				memory.add(key(worker*100+index), hRefusal{}, time.Now())
				memory.find(key(index), time.Now())
			}
		})
	}
	group.Wait()
}
