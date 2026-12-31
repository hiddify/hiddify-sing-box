// Ported from patterniha/Xray-core's "Decoy222" dialMode
// (https://github.com/patterniha/Xray-core, transport/internet/decoy at 0ede5d30e090, Mozilla Public
// License 2.0). Changes: the hop
// probes go through the caller's dialer, the logs through sing-box's logger, no counters, no WinDivert.

package decoy222

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"

	utls "github.com/metacubex/utls"
)

type decoyMethod int

const (
	decoyHello decoyMethod = iota
	decoySwap
	decoyHex
	decoyGet
	decoyPost
	decoyEmbed
)

var methods = [...]struct {
	word, old string
	// fallback is for a ClientHello that plan can't use
	plan, fallback func(data []byte, start, end int, o *decoyOption) decoyPlan
}{
	decoyHello: {"hello", "clienthello", helloPlan, swapPlan},
	decoySwap:  {"swap", "fullhello", swapPlan, helloPlan},
	decoyHex:   {"hex", "", hexPlan, nil},
	decoyGet:   {"get", "", requestPlan, nil},
	decoyPost:  {"post", "", requestPlan, nil},
	decoyEmbed: {"embed", "", nil, nil},
}

func methodByWord(word string) (decoyMethod, bool) {
	for m, def := range methods {
		if word != "" && (word == def.word || word == def.old) {
			return decoyMethod(m), true
		}
	}
	return 0, false
}

type dropMode int

const (
	dropAuto dropMode = iota
	dropTTL
	// auto tries these in this order: many networks drop packets with IP options at once
	dropMD5
	dropOptions
	dropKinds
)

var dropWords = [dropKinds]string{dropAuto: "auto", dropOptions: "ipopt", dropMD5: "md5"}

type decoyDrop struct {
	kind dropMode
	ttl  int
}

func (d decoyDrop) String() string {
	if d.kind == dropTTL {
		return "ttl " + strconv.Itoa(d.ttl)
	}
	return dropWords[d.kind]
}

func parseDrop(word string) (decoyDrop, bool) {
	for kind, w := range dropWords {
		if w != "" && w == word {
			return decoyDrop{kind: dropMode(kind)}, true
		}
	}
	ttl, err := strconv.Atoi(word)
	if err != nil {
		return decoyDrop{}, false
	}
	return decoyDrop{kind: dropTTL, ttl: ttl}, true
}

type decoyOption struct {
	method decoyMethod
	drop   decoyDrop
	strict bool
	decoy  string
	raw    []byte
	fresh  [][2]int
	// the shortest decoy wanted, 0 for any
	least int
}

type Option = decoyOption

// ProbeFunc opens a TCP connection to the server of a decoy connection whose packets, the SYN
// included, have this TTL (hop limit), to find how far the server is.
type ProbeFunc = func(ctx context.Context, ttl int) (net.Conn, error)

func Parse(spec string) (*Option, bool) {
	o := &Option{}
	word, rest, _ := strings.Cut(spec, ".")
	if word == "strict" {
		o.strict = true
		word, rest, _ = strings.Cut(rest, ".")
	}
	if word == "transmitfile" && strings.Contains(rest, ".") {
		// Xray's choice of its TransmitFile method over WinDivert: here it is the only one
		word, rest, _ = strings.Cut(rest, ".")
	}
	switch word {
	case "cut1", "cut2", "cut3", "cut4", "hellostart", "hostname":
		// words of older versions, not the start of a name
		if strings.Contains(rest, ".") {
			return nil, false
		}
	}
	if m, ok := methodByWord(word); ok && (m == decoyHex || strings.Contains(rest, ".")) {
		o.method = m
		word, rest, _ = strings.Cut(rest, ".")
	}
	name, explicitDrop := word, false
	if rest != "" {
		name = word + "." + rest
		if word == "auto-ipopt" {
			return nil, false
		}
		if d, ok := parseDrop(word); ok {
			if d.kind == dropTTL && (d.ttl < 1 || d.ttl > 255 || strconv.Itoa(d.ttl) != word) {
				return nil, false
			}
			o.drop, name, explicitDrop = d, rest, true
		}
	}
	if o.method == decoyEmbed && o.drop.kind != dropAuto && o.drop.kind != dropTTL {
		return nil, false
	}
	if o.method == decoyHex {
		raw, err := hex.DecodeString(strings.TrimPrefix(name, "0x"))
		o.raw, o.fresh = raw, freshSpans(raw)
		if _, ttl := parseDrop(name); ttl && len(raw) == 1 && !explicitDrop {
			// hex.17 is a TTL without a decoy, hex.0x17 is a decoy
			return nil, false
		}
		return o, err == nil && len(raw) > 0
	}
	if !validName(name) || !explicitDrop && !strings.Contains(name, ".") {
		return nil, false
	}
	o.decoy = strings.ToLower(name)
	return o, true
}

func NewConn(ctx context.Context, conn net.Conn, opt *Option, probe ProbeFunc) (net.Conn, error) {
	if opt.method == decoyEmbed {
		return nil, errors.New("Decoy222: embed is not a kernel decoy")
	}
	o := *opt
	return newDecoyConn(ctx, conn, &o, probe)
}

func (o *Option) Embedded() bool { return o.method == decoyEmbed }

func (o *Option) Strict() bool { return o.strict }

func (o *Option) EmbedTTL() int {
	if o.drop.kind == dropTTL {
		return o.drop.ttl
	}
	return 1
}

func (o *Option) EmbedName() string { return o.decoy }

func SplitName(hello []byte) []byte {
	start, end, ok := sniSpan(hello)
	if !ok {
		return nil
	}
	return tlsRecordSplit(hello, (start+end)/2)
}

func validName(name string) bool {
	if name == "" || len(name) > 253 || net.ParseIP(name) != nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
	}
	for _, c := range []byte(name) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

type decoyPlan struct {
	real, decoy, tail []byte
	how, why          string
}

func buildDecoyPlan(data []byte, o *decoyOption) (decoyPlan, bool) {
	start, end, ok := sniSpan(data)
	if !ok {
		return decoyPlan{why: "the write is no whole ClientHello with a server name (a mask above split or prefixed it?)"}, false
	}
	m := methods[o.method]
	p := m.plan(data, start, end, o)
	if len(p.real) == 0 && m.fallback != nil {
		why := p.why
		if p = m.fallback(data, start, end, o); p.why != "" {
			why += "; " + p.why
		}
		p.why = why
	}
	return p, len(p.real) > 0
}

func swapPlan(data []byte, start, end int, o *decoyOption) decoyPlan {
	head, err := fakeSNIDecoy(data, start, end, o.decoy)
	if err != nil {
		return decoyPlan{why: "swap: " + err.Error()}
	}
	recEnd := tlsRecordEnd(data)
	if len(data) < recEnd || recEnd < tlsHelloEnd(data) {
		return decoyPlan{why: "swap: the ClientHello is not one whole record"}
	}
	whole := append(head, data[end:recEnd]...)
	nameFirst(whole)
	// the last few bytes go out as a record of their own after the decoy: some filters
	// keep the first copy of a hello until bytes past it arrive, and put it back into a resend
	framed := frame(data, start, end, recEnd)
	return decoyPlan{real: framed[:recEnd], decoy: whole, tail: framed[recEnd:], how: "swap"}
}

// frame cuts the real ClientHello into TLS records for a decoy of n bytes. One cut is where the
// decoy ends: some filters drop the connection unless a record header follows the decoy's
// record. The name cut is in the middle of the real name: other filters read the later packets
// too. They skip a ClientHello that goes on past the end of its record, as in the first part,
// but when the rest needs a second packet, they read that one as a list of extensions.
// A ClientHello that is not longer than the decoy gets more cuts before the decoy's end, each
// makes it a record header longer. A very short hex decoy leaves no room for a record before its
// end, then only the name is cut.
func frame(data []byte, start, end, n int) []byte {
	name, early := (start+end)/2, max(0, n-tlsRecordEnd(data)+tlsRecordHeader)/tlsRecordHeader
	if n < firstCut {
		return tlsRecordSplit(data, name)
	}
	if early == 0 && name < n {
		early = 1
	}
	// the headers of the early cuts move the rest on
	last := n - early*tlsRecordHeader
	var cuts []int
	for at := max(min(name-early/2, last-early), firstCut); len(cuts) < early; at++ {
		cuts = append(cuts, at)
	}
	cuts = append(cuts, last)
	if name > last {
		cuts = append(cuts, name)
	}
	return tlsRecordSplit(data, cuts...)
}

// helloPlan's decoy is Chrome 120's ClientHello: without a post-quantum key share it fits in
// one packet. The rest is not longer, so it fits in one too, even while shortResend keeps the
// packets short: some filters keep the decoy, and put it back into the resend of the first part
// until they have seen all of the rest.
func helloPlan(data []byte, start, end int, o *decoyOption) decoyPlan {
	decoy := ClientHello(o.decoy, utls.HelloChrome_120, max(o.least, unpadded))
	// frame makes two cuts
	half := min((tlsRecordEnd(data)+1)/2+tlsRecordHeader, onePacket)
	decoy = fillTicket(decoy, half-len(decoy))
	framed := frame(data, start, end, len(decoy))
	if decoy == nil || framed == nil {
		return decoyPlan{why: "hello: the ClientHello is not whole in the write, or too short for the decoy"}
	}
	return decoyPlan{real: framed[:len(decoy)], decoy: decoy, tail: framed[len(decoy):], how: "hello"}
}

func hexPlan(data []byte, start, end int, o *decoyOption) decoyPlan {
	framed := frame(data, start, end, len(o.raw))
	if framed == nil {
		return decoyPlan{why: "the ClientHello is not whole in the write, or too short for the hex decoy"}
	}
	n := len(o.raw)
	return decoyPlan{real: framed[:n], decoy: refreshed(o.raw, o.fresh), tail: framed[n:], how: "hex"}
}

// onePacket is what every path carries in one packet
const onePacket = 1200

// unpadded is longer than any ClientHello with Chrome's padding. Chrome pads only short ones, never
// one with a ticket as long as fillTicket's.
const unpadded = 522

func requestPlan(data []byte, _, _ int, o *decoyOption) decoyPlan {
	verb, path, how := "GET", "/", "get"
	if o.method == decoyPost {
		verb, path, how = "POST", "/api", "post"
	}
	n := min(len(data)-1, onePacket)
	return decoyPlan{real: data[:n], decoy: requestDecoy(verb, path, o.decoy, n), tail: data[n:], how: how}
}

func requestDecoy(verb, path, name string, n int) []byte {
	head := []byte(verb + " " + path + " HTTP/1.1\r\nHost: " + name + "\r\nX-Pad: ")
	d := append(head, bytes.Repeat([]byte("a"), max(0, n-len(head)-4))...)
	return append(d, "\r\n\r\n"...)[:n]
}

const (
	tlsHandshakeRecord = 0x16
	tlsClientHello     = 0x01
	tlsRecordHeader    = 5
	tlsHandshakeHeader = 4
	tlsSessionIDAt     = tlsRecordHeader + tlsHandshakeHeader + 2 + 32
	tlsExtensionHeader = 4
	sniNameAt          = 9
	sniLengthAt        = 2
	sniListLengthAt    = 4
	sniNameLengthAt    = 7
	sessionTicket      = 35
	// Windows and old OpenSSL servers refuse a first record under 6 bytes
	firstCut = tlsRecordHeader + 6
	// a name that begins before this is in the first packet. Some firewalls want an allowed one there
	firstPacket = 1000
)

func u16(b []byte, at int) int { return int(binary.BigEndian.Uint16(b[at:])) }

func putU16(b []byte, at, v int) { binary.BigEndian.PutUint16(b[at:], uint16(v)) }

func addU16(b []byte, at, delta int) { putU16(b, at, u16(b, at)+delta) }

func tlsRecordEnd(b []byte) int { return tlsRecordHeader + u16(b, 3) }

func tlsHelloEnd(b []byte) int {
	return tlsRecordHeader + tlsHandshakeHeader + (int(b[6])<<16 | int(b[7])<<8 | int(b[8]))
}

func helloSessionID(b []byte) []byte {
	if len(b) <= tlsSessionIDAt || b[0] != tlsHandshakeRecord {
		return nil
	}
	n := int(b[tlsSessionIDAt])
	if n == 0 || len(b) < tlsSessionIDAt+1+n {
		return nil
	}
	return b[tlsSessionIDAt+1 : tlsSessionIDAt+1+n]
}

func helloExtensions(b []byte) (int, int) {
	p := tlsSessionIDAt
	p += 1 + int(b[p])
	p += 2 + u16(b, p)
	p += 1 + int(b[p])
	return p, p + 2 + u16(b, p)
}

func sniSpan(b []byte) (start, end int, ok bool) {
	defer func() {
		if recover() != nil {
			start, end, ok = 0, 0, false
		}
	}()
	if len(b) <= tlsRecordHeader || b[0] != tlsHandshakeRecord || b[tlsRecordHeader] != tlsClientHello {
		return 0, 0, false
	}
	limit := min(len(b), tlsRecordEnd(b))
	p, extEnd := helloExtensions(b)
	for p += 2; p+tlsExtensionHeader <= min(extEnd, limit); p += tlsExtensionHeader + u16(b, p+2) {
		if u16(b, p) != 0 {
			continue
		}
		start = p + sniNameAt
		n := u16(b, p+sniNameLengthAt)
		if n > 0 && start+n <= limit {
			return start, start + n, true
		}
		return 0, 0, false
	}
	return 0, 0, false
}

func extensionTypes(b []byte, p, end int) (map[uint16]bool, int) {
	seen := map[uint16]bool{}
	q := p + 2
	for q+tlsExtensionHeader <= min(end, len(b)) {
		seen[uint16(u16(b, q))] = true
		q += tlsExtensionHeader + u16(b, q+2)
	}
	return seen, q
}

func spareType(seen map[uint16]bool) []byte {
	for v := 0x0a; v < 0x100; v += 0x10 {
		if !seen[uint16(v<<8|v)] {
			return []byte{byte(v), byte(v)}
		}
	}
	return nil
}

// fakeSNIDecoy keeps the length: a shorter name is padded with a spare extension, a longer
// one takes its bytes from the session ID.
func fakeSNIDecoy(hello []byte, start, end int, name string) (decoy []byte, err error) {
	defer func() {
		if recover() != nil {
			decoy, err = nil, errors.New("malformed ClientHello")
		}
	}()
	white := []byte(name)
	shrink := (end - start) - len(white)
	sidLen := int(hello[tlsSessionIDAt])
	extLenAt, extEnd := helloExtensions(hello)
	extAt := start - sniNameAt
	var filler []byte
	cut := 0
	if shrink < 0 {
		cut = -shrink
	} else if shrink > 0 {
		cut = max(0, tlsExtensionHeader-shrink)
		seen, _ := extensionTypes(hello, extLenAt, extEnd)
		spare := spareType(seen)
		if spare == nil {
			return nil, errors.New("no spare extension type")
		}
		body := max(0, shrink-tlsExtensionHeader)
		filler = append(append(spare, byte(body>>8), byte(body)), make([]byte, body)...)
	}
	if cut > sidLen {
		return nil, errors.New("the session ID is too short for the longer name")
	}
	d := append([]byte{}, hello[:start]...)
	addU16(d, extLenAt, cut)
	for _, at := range []int{sniLengthAt, sniListLengthAt, sniNameLengthAt} {
		addU16(d, extAt+at, -shrink)
	}
	d = append(append(d, white...), filler...)
	d[tlsSessionIDAt] = byte(sidLen - cut)
	from := tlsSessionIDAt + 1 + sidLen - cut
	return append(d[:from], d[from+cut:]...), nil
}

// nameFirst moves a server name that is not in the first packet to the front of the extensions,
// behind a GREASE one: Chrome sends them in a random order.
func nameFirst(hello []byte) {
	start, _, ok := sniSpan(hello)
	if !ok || start < firstPacket {
		return
	}
	at := start - sniNameAt
	end := at + tlsExtensionHeader + u16(hello, at+2)
	to, _ := helloExtensions(hello)
	if to += 2; u16(hello, to)&0x0f0f == 0x0a0a {
		to += tlsExtensionHeader + u16(hello, to+2)
	}
	name := append([]byte{}, hello[at:end]...)
	copy(hello[to+len(name):end], hello[to:at])
	copy(hello[to:], name)
}

func tlsRecordSplit(data []byte, cuts ...int) []byte {
	if len(data) <= tlsRecordHeader || data[0] != tlsHandshakeRecord {
		return nil
	}
	end := tlsRecordEnd(data)
	if end > len(data) {
		return nil
	}
	body := data[tlsRecordHeader:end]
	bounds := []int{0}
	for _, c := range cuts {
		c -= tlsRecordHeader
		if c <= bounds[len(bounds)-1] || c >= len(body) {
			return nil
		}
		bounds = append(bounds, c)
	}
	bounds = append(bounds, len(body))
	var out []byte
	for i := 0; i+1 < len(bounds); i++ {
		part := body[bounds[i]:bounds[i+1]]
		out = append(out, data[0], data[1], data[2], byte(len(part)>>8), byte(len(part)))
		out = append(out, part...)
	}
	return append(out, data[end:]...)
}

// ClientHello is a ClientHello of fingerprint id for name: of 24 the first one that has least
// bytes or more and name in the first packet, or else the last one.
func ClientHello(name string, id utls.ClientHelloID, least int) (hello []byte) {
	for range 24 {
		u := utls.UClient(nil, &utls.Config{ServerName: name, InsecureSkipVerify: true}, id)
		if u.BuildHandshakeState() != nil {
			break
		}
		raw := u.HandshakeState.Hello.Raw
		hello = append([]byte{0x16, 3, 1, byte(len(raw) >> 8), byte(len(raw))}, raw...)
		if len(hello) >= least && bytes.Index(hello, []byte(name)) < firstPacket {
			break
		}
		id.Seed = nil // a new shape for the randomized fingerprints
	}
	return hello
}

// fillTicket makes hello n bytes longer with a session ticket, as browsers send one to servers they
// know.
func fillTicket(hello []byte, n int) []byte {
	if n <= 0 || hello == nil {
		return hello
	}
	p, end := helloExtensions(hello)
	for at := p + 2; at < end; at += tlsExtensionHeader + u16(hello, at+2) {
		if u16(hello, at) != sessionTicket {
			continue
		}
		// the lengths of the extension, of all of them, of the ClientHello and of its record
		for _, length := range []int{at + 2, p, tlsRecordHeader + 2, 3} {
			addU16(hello, length, n)
		}
		ticket := make([]byte, n)
		_, _ = rand.Read(ticket)
		return slices.Insert(hello, at+tlsExtensionHeader, ticket...)
	}
	return hello
}

// probeBytes is how many bytes of its ClientHello a probe keeps back: nine for its first TTLs, one
// that surely arrives, up to fourteen for the TTLs below and one that never goes out.
const probeBytes = 25

// probeHello is a ClientHello like the decoy's, nil when the decoy is none. Its first packet has
// to hold the whole name: some firewalls want an allowed one there.
func (o *decoyOption) probeHello() []byte {
	for range 24 {
		hello := refreshed(o.raw, o.fresh)
		if o.method != decoyHex {
			hello = ClientHello(o.decoy, utls.HelloChrome_120, 0)
		}
		if _, end, ok := sniSpan(hello); ok && end <= len(hello)-probeBytes {
			return hello
		}
	}
	return nil
}

func freshSpans(h []byte) (spans [][2]int) {
	defer func() {
		if recover() != nil {
			spans = nil
		}
	}()
	if len(h) <= tlsSessionIDAt || h[0] != tlsHandshakeRecord || h[tlsRecordHeader] != tlsClientHello {
		return nil
	}
	add := func(from, to int) {
		_ = h[from:to]
		spans = append(spans, [2]int{from, to})
	}
	add(tlsRecordHeader+tlsHandshakeHeader+2, tlsSessionIDAt)
	add(tlsSessionIDAt+1, tlsSessionIDAt+1+int(h[tlsSessionIDAt]))
	p, end := helloExtensions(h)
	for q := p + 2; q+tlsExtensionHeader <= end; q += tlsExtensionHeader + u16(h, q+2) {
		if u16(h, q) != 51 {
			continue
		}
		list := q + tlsExtensionHeader + 2
		for k := list; k+4 <= list+u16(h, list-2); k += 4 + u16(h, k+2) {
			add(k+4, k+4+u16(h, k+2))
		}
	}
	return spans
}

func refreshed(hello []byte, spans [][2]int) []byte {
	h := append([]byte{}, hello...)
	for _, span := range spans {
		_, _ = rand.Read(h[span[0]:span[1]])
	}
	return h
}

func isChangeCipherSpec(p []byte) bool {
	return len(p) == 6 && p[0] == 0x14 && p[3] == 0 && p[4] == 1
}

// partialHello: b is the start of a ClientHello record, a later write brings the rest.
func partialHello(b []byte) bool {
	return len(b) > 0 && b[0] == tlsHandshakeRecord && (len(b) == 1 || b[1] == 3) &&
		(len(b) <= tlsRecordHeader || b[tlsRecordHeader] == tlsClientHello && len(b) < tlsRecordEnd(b))
}

func secondHelloAt(p []byte) int {
	at := 0
	if len(p) > 6 && isChangeCipherSpec(p[:6]) {
		at = 6
	}
	if len(p) > at+tlsRecordHeader && p[at] == tlsHandshakeRecord && p[at+tlsRecordHeader] == tlsClientHello {
		return at
	}
	return -1
}
