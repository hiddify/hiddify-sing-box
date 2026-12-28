package decoy222

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	utls "github.com/metacubex/utls"
)

func hello(t *testing.T, name string) []byte {
	t.Helper()
	h := ClientHello(name, utls.HelloIOS_12_1, 0)
	if h == nil {
		t.Fatal("no ClientHello")
	}
	return h
}

func nameOf(t *testing.T, b []byte) string {
	t.Helper()
	s, e, ok := sniSpan(b)
	if !ok {
		t.Fatalf("no server name in % x", b)
	}
	return string(b[s:e])
}

func wellFormed(t *testing.T, b []byte) {
	t.Helper()
	if len(b) != tlsRecordEnd(b) || tlsHelloEnd(b) != len(b) {
		t.Fatalf("record or handshake length off: len %d, record end %d, hello end %d", len(b), tlsRecordEnd(b), tlsHelloEnd(b))
	}
	p, end := helloExtensions(b)
	if _, stopped := extensionTypes(b, p, end); end != len(b) || stopped != end {
		t.Fatalf("extensions end at %d, walk stops at %d, record at %d", end, stopped, len(b))
	}
}

func reassemble(t *testing.T, b []byte) []byte {
	t.Helper()
	var body []byte
	for len(b) > 0 {
		if len(b) < tlsRecordHeader || len(b) < tlsRecordEnd(b) {
			t.Fatalf("truncated record")
		}
		body = append(body, b[tlsRecordHeader:tlsRecordEnd(b)]...)
		b = b[tlsRecordEnd(b):]
	}
	return body
}

func TestH_Parse(t *testing.T) {
	ttl := func(n int) decoyDrop { return decoyDrop{kind: dropTTL, ttl: n} }
	for _, c := range []struct {
		spec string
		want decoyOption
	}{
		{"chatgpt.com", decoyOption{decoy: "chatgpt.com"}},
		{"auto.chatgpt.com", decoyOption{decoy: "chatgpt.com"}},
		{"auto.ChatGPT.COM", decoyOption{decoy: "chatgpt.com"}},
		{"17.a.b.example.com", decoyOption{drop: ttl(17), decoy: "a.b.example.com"}},
		{"hello.www.chess.com", decoyOption{decoy: "www.chess.com"}},
		{"hello.com", decoyOption{decoy: "hello.com"}},
		{"swap.17.chess.com", decoyOption{method: decoySwap, drop: ttl(17), decoy: "chess.com"}},
		{"get.chess.com", decoyOption{method: decoyGet, decoy: "chess.com"}},
		{"get.auto.chess.com", decoyOption{method: decoyGet, decoy: "chess.com"}},
		{"strict.post.9.chess.com", decoyOption{method: decoyPost, drop: ttl(9), strict: true, decoy: "chess.com"}},
		{"strict.www.chess.com", decoyOption{strict: true, decoy: "www.chess.com"}},
		{"strict.auto.chatgpt.com", decoyOption{strict: true, decoy: "chatgpt.com"}},
		{"embed.chatgpt.com", decoyOption{method: decoyEmbed, decoy: "chatgpt.com"}},
		{"embed.auto.chatgpt.com", decoyOption{method: decoyEmbed, decoy: "chatgpt.com"}},
		{"strict.embed.3.chatgpt.com", decoyOption{method: decoyEmbed, drop: ttl(3), strict: true, decoy: "chatgpt.com"}},
		{"embed.17.com", decoyOption{method: decoyEmbed, drop: ttl(17), decoy: "com"}},
		{"auto.get.example.com", decoyOption{decoy: "get.example.com"}},
		{"auto.hostname.md5.example.com", decoyOption{decoy: "hostname.md5.example.com"}},
		{"clienthello.auto.hello.com", decoyOption{decoy: "hello.com"}},
		{"strict.fullhello.17.chatgpt.com", decoyOption{method: decoySwap, drop: ttl(17), strict: true, decoy: "chatgpt.com"}},
		{"hex.474554202F20", decoyOption{method: decoyHex}},
		{"hex.0x474554202f20", decoyOption{method: decoyHex}},
		{"hex.17.474554202F20", decoyOption{method: decoyHex, drop: ttl(17)}},
		{"strict.hex.md5.0x474554202F20", decoyOption{method: decoyHex, drop: decoyDrop{kind: dropMD5}, strict: true}},
	} {
		got, ok := Parse(c.spec)
		if !ok || got.method != c.want.method || got.drop != c.want.drop || got.strict != c.want.strict || got.decoy != c.want.decoy {
			t.Errorf("%s: got %+v, %v", c.spec, got, ok)
		}
		if ok && got.method == decoyHex && string(got.raw) != "GET / " {
			t.Errorf("%s: raw %q", c.spec, got.raw)
		}
	}
	for _, bad := range []string{
		"", "auto", "auto.", "embed", "md5", "strict", "strict.auto", "hellostart",
		"0.a.com", "256.a.com", "+5.a.com", "017.a.com",
		"auto-ipopt.chatgpt.com", "hellostart.auto.chatgpt.com", "hostname.17.chatgpt.com", "embed.auto-ipopt.a.com", "get.auto-ipopt.a.com",
		"embed.md5.a.com", "embed.ipopt.a.com",
		"hex.0x47455", "hex.0xzz", "hex.0x", "hex.SSH-2.0-OpenSSH", "hex.auto.4745542", "hex.17", "hex.17.", "hex.auto.chatgpt.com", "hex.auto.",
		"auto.1.2.3.4", "auto.a.com.", "auto.a b.com", "auto.a..com", "auto.a_b.com",
		"auto." + strings.Repeat("a", 64) + ".com", "auto." + strings.Repeat("a.", 127) + "com",
	} {
		if _, ok := Parse(bad); ok {
			t.Errorf("%q must be refused", bad)
		}
	}
}

func TestH_OptionAccessors(t *testing.T) {
	for _, c := range []struct{ spec, method, drop string }{
		{"chess.com", "hello", "auto"},
		{"fullhello.17.chess.com", "swap", "ttl 17"},
		{"get.ipopt.chess.com", "get", "ipopt"},
		{"hex.md5.474554202F20", "hex", "md5"},
	} {
		o, _ := Parse(c.spec)
		if methods[o.method].word != c.method || o.drop.String() != c.drop {
			t.Errorf("%s: method %q, drop %q", c.spec, methods[o.method].word, o.drop.String())
		}
	}
	if o, _ := Parse("embed.a.com"); !o.Embedded() || o.EmbedTTL() != 1 || o.EmbedName() != "a.com" {
		t.Errorf("embed: ttl %d, name %q", o.EmbedTTL(), o.EmbedName())
	}
	if o, _ := Parse("embed.3.a.com"); o.EmbedTTL() != 3 {
		t.Errorf("embed.3: ttl %d", o.EmbedTTL())
	}
}

func TestH_SniSpan(t *testing.T) {
	h := hello(t, "blocked.example.org")
	if got := nameOf(t, h); got != "blocked.example.org" {
		t.Fatalf("got %q", got)
	}
	for _, b := range [][]byte{nil, {0x16}, h[:20], h[:60], []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), bytes.Repeat([]byte{0x16, 1}, 40)} {
		if _, _, ok := sniSpan(b); ok {
			t.Errorf("found a name in % x", b)
		}
	}
}

func TestH_FakeSNIDecoyKeepsTheLength(t *testing.T) {
	real := "blocked-site.example.org"
	h := hello(t, real)
	start, end, _ := sniSpan(h)
	for _, decoy := range []string{
		"whitelist-ok.example.org", "a-much-longer-whitelisted.example.org",
		"blocked-site.example.or", "blocked-site.example.o", "blocked-site.example.", "w.com",
	} {
		d, err := fakeSNIDecoy(h, start, end, decoy)
		if err != nil {
			t.Fatalf("%s: %v", decoy, err)
		}
		if len(d) != end || nameOf(t, d) != decoy {
			t.Fatalf("%s: %d bytes, want %d, name %q", decoy, len(d), end, nameOf(t, d))
		}
	}
	if _, err := fakeSNIDecoy(h, start, end, strings.Repeat("x", len(real)+33)); err == nil {
		t.Fatal("a name longer than the session ID can absorb must fail")
	}
}

func TestH_TLSRecordSplit(t *testing.T) {
	h := hello(t, "blocked.example.org")
	if !bytes.Equal(reassemble(t, tlsRecordSplit(h, 50, 100)), h[tlsRecordHeader:]) {
		t.Fatal("records don't reassemble to the original body")
	}
	for _, cuts := range [][]int{{0}, {5}, {len(h)}, {60, 50}} {
		if tlsRecordSplit(h, cuts...) != nil {
			t.Errorf("cuts %v must be refused", cuts)
		}
	}
}

func TestH_PlanPerMethod(t *testing.T) {
	h := hello(t, "blocked-site.example.org")
	data := append(append([]byte{}, h...), 0x17, 3, 3, 0, 2, 'h', 'i')
	long := "a.very.long.whitelisted.name.example.com"
	for _, c := range []struct {
		spec, how string
		name      string
		prefix    string
	}{
		{spec: "swap.ok.example.com", how: "swap", name: "ok.example.com"},
		{spec: "swap." + long, how: "swap", name: long},
		{spec: "hello.ok.example.com", how: "hello", name: "ok.example.com"},
		{spec: "get.chess.com", how: "get", prefix: "GET / HTTP/1.1\r\nHost: chess.com\r\nX-Pad: a"},
		{spec: "post.chess.com", how: "post", prefix: "POST /api HTTP/1.1\r\nHost: chess.com\r\nX-Pad: a"},
		{spec: "hex.5." + hex.EncodeToString([]byte("SSH-2.0-OpenSSH_9.6\r\n")), how: "hex", prefix: "SSH-2.0-OpenSSH_9.6\r\n"},
	} {
		o, _ := Parse(c.spec)
		plan, ok := buildDecoyPlan(data, o)
		if !ok || plan.how != c.how || plan.why != "" || len(plan.real) != len(plan.decoy) {
			t.Fatalf("%s: ok %v, how %q, why %q, real %d, decoy %d", c.spec, ok, plan.how, plan.why, len(plan.real), len(plan.decoy))
		}
		stream := append(append([]byte{}, plan.real...), plan.tail...)
		if !bytes.Equal(reassemble(t, stream), reassemble(t, data)) {
			t.Fatalf("%s: the real stream changed", c.spec)
		}
		seen := append(append([]byte{}, plan.decoy...), plan.tail...)
		if c.name != "" && !strings.HasSuffix(nameOf(t, seen), c.name) || !bytes.HasPrefix(seen, []byte(c.prefix)) {
			t.Fatalf("%s: the middlebox reads %q", c.spec, seen[:60])
		}
		if c.how == "swap" || c.how == "hello" {
			wellFormed(t, plan.decoy)
		}
		if sid := helloSessionID(plan.decoy); c.how == "hello" && (sid == nil || bytes.Equal(sid, helloSessionID(data))) {
			t.Fatalf("%s: Read can't tell the decoy from the real ClientHello by its session ID", c.spec)
		}
	}
	if _, ok := buildDecoyPlan([]byte("GET / HTTP/1.1\r\n\r\n"), &decoyOption{method: decoySwap, decoy: "a.com"}); ok {
		t.Fatal("data without a server name must go out unchanged")
	}
}

func TestH_PlanFallbacks(t *testing.T) {
	h := hello(t, "blocked-site.example.org")
	long := strings.Repeat("a", 60) + ".example.com"
	for _, c := range []struct {
		name string
		data []byte
		o    decoyOption
		how  string
		why  string
		ok   bool
	}{
		{"hello not whole", h[:len(h)-1], decoyOption{decoy: "a.com"}, "", "hello: the ClientHello is not whole in the write, or too short for the decoy; swap: the ClientHello is not one whole record", false},
		{"swap with a name the session ID can't absorb", h, decoyOption{method: decoySwap, decoy: long}, "hello", "swap: the session ID is too short for the longer name", true},
		{"hex as long as the hello", h, decoyOption{method: decoyHex, raw: make([]byte, len(h))}, "hex", "", true},
		{"hex too long for the hello", h, decoyOption{method: decoyHex, raw: make([]byte, 6*len(h))}, "", "the ClientHello is not whole in the write, or too short for the hex decoy", false},
	} {
		plan, ok := buildDecoyPlan(c.data, &c.o)
		if ok != c.ok || plan.how != c.how || plan.why != c.why || len(plan.real) != len(plan.decoy) {
			t.Errorf("%s: ok %v, how %q, why %q, real %d, decoy %d", c.name, ok, plan.how, plan.why, len(plan.real), len(plan.decoy))
		}
	}
}

func TestH_SwapPlanSendsAWholeDecoyThenARecord(t *testing.T) {
	h := hello(t, "blocked-site.example.org")
	plan, _ := buildDecoyPlan(h, &decoyOption{method: decoySwap, decoy: "ok.example.com"})
	if plan.how != "swap" || len(plan.decoy) != len(plan.real) || len(plan.tail) <= tlsRecordHeader || plan.tail[0] != tlsHandshakeRecord {
		t.Fatalf("how %q, decoy %d, real %d, tail %x", plan.how, len(plan.decoy), len(plan.real), plan.tail)
	}
	wellFormed(t, plan.decoy)
	if nameOf(t, plan.decoy) != "ok.example.com" {
		t.Fatalf("the middlebox reads %q", nameOf(t, plan.decoy))
	}
}

func TestH_HexClientHelloIsFreshPerConnection(t *testing.T) {
	real := hello(t, "real.example.org")
	small := ClientHello("a.com", utls.HelloChrome_120, 0)
	o, _ := Parse("hex.auto." + hex.EncodeToString(small))
	a, _ := buildDecoyPlan(real, o)
	b, _ := buildDecoyPlan(real, o)
	if len(o.fresh) != 4 || bytes.Equal(a.decoy, b.decoy) || bytes.Equal(helloSessionID(a.decoy), helloSessionID(b.decoy)) || nameOf(t, a.decoy) != "a.com" {
		t.Fatalf("a ClientHello hex decoy must change per connection and keep its name: %d spans", len(o.fresh))
	}
	for cut := range small {
		freshSpans(small[:cut])
	}
}

func TestH_SecondHelloAt(t *testing.T) {
	h := hello(t, "blocked-site.example.org")
	ccs := []byte{0x14, 3, 3, 0, 1, 1}
	for _, c := range []struct {
		p    []byte
		want int
	}{
		{h, 0},
		{append(append([]byte{}, ccs...), h...), 6},
		{ccs, -1},
		{append(append([]byte{}, ccs...), 0x17, 3, 3, 0, 2, 1, 2), -1},
		{[]byte{0x16, 3, 3, 0, 4, 0x10, 0, 0, 0}, -1},
		{nil, -1},
	} {
		if got := secondHelloAt(c.p); got != c.want {
			t.Errorf("% x...: got %d, want %d", c.p[:min(len(c.p), 8)], got, c.want)
		}
	}
	if !isChangeCipherSpec(ccs) || isChangeCipherSpec(h) {
		t.Error("isChangeCipherSpec")
	}
}

func TestH_RequestDecoyLength(t *testing.T) {
	name := strings.Repeat("a.", 125) + "com"
	for n := 1; n <= requestDecoyBytes; n++ {
		if d := requestDecoy("POST", "/api", name, n); len(d) != n {
			t.Fatalf("n %d: %d bytes", n, len(d))
		}
	}
}

func TestH_SplitName(t *testing.T) {
	h := hello(t, "blocked-site.example.org")
	split := SplitName(h)
	if split == nil || bytes.Contains(split, []byte("blocked-site.example.org")) || !bytes.Equal(reassemble(t, split), h[tlsRecordHeader:]) {
		t.Fatal("the name must be cut across two records that reassemble to the hello")
	}
	if SplitName([]byte("GET / HTTP/1.1\r\n\r\n")) != nil {
		t.Fatal("no name, no split")
	}
}
