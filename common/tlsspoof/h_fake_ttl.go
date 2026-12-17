package tlsspoof

import (
	"net"

	E "github.com/sagernet/sing/common/exceptions"
)

// fake-ttl sends the fake ClientHello on the connection's own socket, with a TTL (IPv6 hop limit)
// too small to reach the server, and then makes the kernel retransmit the real bytes in its place:
// the fake is spliced from a page of this process into the socket, and once it has left, the page
// is overwritten with the real bytes, which the retransmission reads. A DPI on the path sees the
// fake as the first data of the connection; the server only ever gets the real ClientHello. It
// needs no raw socket and no root (Linux and Android), unlike the other methods.

const (
	// MethodFakeTTL is the kind of the fake-ttl method; its TTL is in the bits above the kind.
	MethodFakeTTL Method = 0x10

	MethodNameFakeTTL = "fake-ttl"

	// DefaultFakeTTL is the TTL of the fake when spoof_ttl is not set.
	DefaultFakeTTL = 8

	methodKindMask Method = 0xff
	methodTTLShift        = 8
)

// Kind is the method without its parameters.
func (m Method) Kind() Method {
	return m & methodKindMask
}

// TTL is the TTL of the fake of a fake-ttl method, 0 for the others.
func (m Method) TTL() int {
	if m.Kind() != MethodFakeTTL {
		return 0
	}
	ttl := int(m >> methodTTLShift & 0xff)
	if ttl == 0 {
		return DefaultFakeTTL
	}
	return ttl
}

// WithTTL sets the TTL of the fake (spoof_ttl); 0 keeps the default. Only fake-ttl takes one.
func (m Method) WithTTL(ttl int) (Method, error) {
	if ttl == 0 {
		return m, nil
	}
	if m.Kind() != MethodFakeTTL {
		return 0, E.New("tls_spoof: spoof_ttl requires spoof_method ", MethodNameFakeTTL)
	}
	if ttl < 1 || ttl > 255 {
		return 0, E.New("tls_spoof: spoof_ttl must be from 1 to 255")
	}
	return m.Kind() | Method(ttl)<<methodTTLShift, nil
}

// ParseOptionsWithTTL is ParseOptions with spoof_ttl.
func ParseOptionsWithTTL(spoof, method string, ttl int) (string, Method, error) {
	spoof, parsedMethod, err := ParseOptions(spoof, method)
	if err != nil {
		return "", 0, err
	}
	if spoof == "" {
		if ttl != 0 {
			return "", 0, E.New("spoof_ttl requires spoof")
		}
		return "", 0, nil
	}
	parsedMethod, err = parsedMethod.WithTTL(ttl)
	if err != nil {
		return "", 0, err
	}
	return spoof, parsedMethod, nil
}

func hParseMethod(s string) (Method, error) {
	if s == MethodNameFakeTTL {
		return MethodFakeTTL, nil
	}
	return 0, E.New("tls_spoof: unknown method: ", s)
}

func hMethodString(m Method) string {
	if m.Kind() == MethodFakeTTL {
		return MethodNameFakeTTL
	}
	return "unknown"
}

// MethodSupported reports whether this platform can send the fake of method.
func MethodSupported(method Method) bool {
	if method.Kind() == MethodFakeTTL {
		return FakeTTLSupported
	}
	return PlatformSupported
}

// MethodNeedsPrivilege reports whether method needs administrator/root rights (raw packets).
func MethodNeedsPrivilege(method Method) bool {
	return method.Kind() != MethodFakeTTL
}

// BuildFakeClientHello is the fake ClientHello the methods send, naming sni.
func BuildFakeClientHello(sni string) ([]byte, error) {
	return buildFakeClientHello(sni)
}

func newSpoofer(conn net.Conn, method Method) (rawSpoofer, error) {
	if method.Kind() != MethodFakeTTL {
		return newRawSpoofer(conn, method)
	}
	if !FakeTTLSupported {
		return nil, E.New("tls_spoof: ", MethodNameFakeTTL, " is not supported on this platform")
	}
	return &fakeTTLSpoofer{conn: conn, ttl: method.TTL()}, nil
}

// fakeWriter is a spoofer that sends the fake together with the first write.
type fakeWriter interface {
	writeWithFake(fake []byte, b []byte) (int, error)
}

type fakeTTLSpoofer struct {
	conn net.Conn
	ttl  int
}

func (s *fakeTTLSpoofer) Inject([]byte) error {
	return E.New("tls_spoof: ", MethodNameFakeTTL, " sends the fake with the first write")
}

func (s *fakeTTLSpoofer) writeWithFake(fake []byte, b []byte) (int, error) {
	return WriteFakeTTL(s.conn, fake, b, s.ttl)
}

func (s *fakeTTLSpoofer) Close() error {
	return nil
}

// hWriteWithFake is the first write of a Conn whose spoofer sends the fake itself. An empty write
// (the one that opens a TCP Fast Open connection) is not the ClientHello.
func (c *Conn) hWriteWithFake(writer fakeWriter, b []byte) (int, error) {
	if len(b) == 0 {
		return c.Conn.Write(b)
	}
	c.injected = true
	n, err := writer.writeWithFake(c.fakeHello, b)
	if err != nil {
		return n, E.Cause(err, "tls_spoof: inject")
	}
	return n, nil
}
