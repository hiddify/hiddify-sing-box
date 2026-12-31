package ghost

import (
	"encoding/binary"
	"math/rand/v2"
	"slices"

	E "github.com/sagernet/sing/common/exceptions"

	utls "github.com/metacubex/utls"
)

const (
	// MaxName keeps the extension with the allowed name below 256 bytes: the filter then reads the high
	// byte of its length, 0, as the end of the urgent bytes.
	MaxName = 200

	urgentCount = 5
	maxRecord   = 1300 // fits in one segment

	extensionServerName = 0x0000
	extensionPadding    = 0x0015

	recordHeader = 5
)

// emptyRecord ends the ClientHello: with the urgent bytes counted, the record ends before it, and it is
// an empty record of its own.
var emptyRecord = []byte{0x17, 0x03, 0x03, 0x00, 0x00}

// helloPlan is how to send one ClientHello record.
type helloPlan struct {
	size   int // of the record
	at     int // where the urgent bytes go: after the type of the first extension
	urgent [urgentCount]byte
}

// matches reports whether p is the record that the plan was made for.
func (p *helloPlan) matches(b []byte) bool {
	return len(b) == p.size && b[0] == 0x16 && slices.Equal(b[len(b)-urgentCount:], emptyRecord)
}

// carrierData returns the content of the first extension: the end of the length of an extension the
// filter sees, then a server_name extension with name, then the start of a padding of skip bytes.
func carrierData(name string, skip int) []byte {
	b := []byte{0, 0, 0}
	b = binary.BigEndian.AppendUint16(b, extensionServerName)
	b = binary.BigEndian.AppendUint16(b, uint16(len(name)+5))
	b = binary.BigEndian.AppendUint16(b, uint16(len(name)+3))
	b = append(b, 0) // host_name
	b = binary.BigEndian.AppendUint16(b, uint16(len(name)))
	b = append(b, name...)
	b = binary.BigEndian.AppendUint16(b, extensionPadding)
	return binary.BigEndian.AppendUint16(b, uint16(skip))
}

// planHello rebuilds the ClientHello of client to show name.
func planHello(client *utls.UConn, name string) (*helloPlan, error) {
	extensions, err := smallExtensions(client.Extensions)
	if err != nil {
		return nil, err
	}
	first, used, err := helloExtensions(client.HandshakeState.Hello.Raw)
	if err != nil {
		return nil, err
	}
	// GREASE values: a server must ignore them, and refuses one that comes twice.
	spare := make([]uint16, 0, 16)
	for i := uint16(0); i < 16; i++ {
		if value := i<<12 | 0x0a00 | i<<4 | 0x0a; !used[value] {
			spare = append(spare, value)
		}
	}
	if len(spare) < 2 {
		return nil, E.New("no spare extension type")
	}
	i := rand.IntN(len(spare))
	carrier := &utls.GenericExtension{Id: spare[i], Data: carrierData(name, 0)}
	shown := spare[(i+1)%len(spare)]
	padding := &utls.GenericExtension{Id: extensionPadding, Data: append(make([]byte, rand.IntN(32)), emptyRecord...)}

	client.Extensions = slices.Concat([]utls.TLSExtension{carrier}, extensions, []utls.TLSExtension{padding})
	if err := client.BuildHandshakeState(); err != nil {
		return nil, err
	}
	plan := &helloPlan{
		size:   recordHeader + len(client.HandshakeState.Hello.Raw),
		at:     recordHeader + first + 2,
		urgent: [urgentCount]byte{0, 0, byte(shown >> 8), byte(shown), 0},
	}
	if plan.size > maxRecord {
		return nil, E.New("the ClientHello is too long: ", plan.size)
	}
	carried := plan.at + 2 + len(carrier.Data) + urgentCount
	carrier.Data = carrierData(name, plan.size-carried)
	return plan, client.BuildHandshakeState()
}

// smallExtensions returns a copy without post-quantum key shares, padding and pre-shared keys.
func smallExtensions(extensions []utls.TLSExtension) ([]utls.TLSExtension, error) {
	small := make([]utls.TLSExtension, 0, len(extensions))
	dropped := map[utls.CurveID]bool{
		utls.X25519MLKEM768:        true,
		utls.X25519Kyber768Draft00: true,
	}
	shares, tooLong := 0, 0
	for _, extension := range extensions {
		switch e := extension.(type) {
		case *utls.UtlsPaddingExtension, utls.PreSharedKeyExtension:
			continue
		case *utls.GenericExtension:
			if e.Id == extensionPadding { // tls_tricks padding; one more would come twice
				continue
			}
		case *utls.KeyShareExtension:
			kept := &utls.KeyShareExtension{}
			for _, share := range e.KeyShares {
				if len(share.Data) > 200 {
					dropped[share.Group] = true
					tooLong++
					continue
				}
				if len(share.Data) > 1 { // else GREASE
					shares++
				}
				kept.KeyShares = append(kept.KeyShares, share)
			}
			extension = kept
		}
		small = append(small, extension)
	}
	if shares == 0 && tooLong > 0 {
		return nil, E.New("the fingerprint has only post-quantum key shares")
	}
	// a server that prefers a group without a share would ask for it
	for i, extension := range small {
		if e, isCurves := extension.(*utls.SupportedCurvesExtension); isCurves {
			small[i] = &utls.SupportedCurvesExtension{Curves: slices.DeleteFunc(slices.Clone(e.Curves), func(id utls.CurveID) bool { return dropped[id] })}
		}
	}
	return small, nil
}

// helloExtensions returns where the first extension of a ClientHello message is, and the types of all.
func helloExtensions(hello []byte) (first int, types map[uint16]bool, err error) {
	bad := E.New("can't parse the ClientHello")
	at := 4 + 2 + 32 // header, version, random
	skip := func(size int) bool {
		if len(hello) < at+size {
			return false
		}
		n := int(hello[at])
		if size == 2 {
			n = int(binary.BigEndian.Uint16(hello[at:]))
		}
		at += size + n
		return true
	}
	// session ID, cipher suites, compression
	if !skip(1) || !skip(2) || !skip(1) || len(hello) < at+2 {
		return 0, nil, bad
	}
	first = at + 2
	types = map[uint16]bool{}
	for at = first; at < len(hello); {
		if len(hello) < at+4 {
			return 0, nil, bad
		}
		types[binary.BigEndian.Uint16(hello[at:])] = true
		at += 2
		skip(2)
	}
	if at != len(hello) {
		return 0, nil, bad
	}
	return first, types, nil
}
