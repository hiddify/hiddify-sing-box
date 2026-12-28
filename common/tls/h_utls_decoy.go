//go:build with_utls

package tls

import (
	"math/rand"
	"net"
	"slices"

	"github.com/sagernet/sing-box/hiddify/decoy222"

	utls "github.com/metacubex/utls"
)

// H: the embed decoy of the final mask decoy222 (Xray's tls.EmbedDecoy, patterniha/Xray-core): a
// whole ClientHello for the decoy's name, in the same fingerprint, is put inside the real one as an
// extension of an unknown type, which servers ignore. The mask then sends it first.

// hWantsDecoy reports whether conn sends a decoy that has to be in the ClientHello of id.
func hWantsDecoy(conn net.Conn, id utls.ClientHelloID) bool {
	return id != utls.HelloGolang && decoy222.FindEmbedTarget(conn) != nil
}

// hEmbedDecoy puts the decoy of conn in spec, the spec of fingerprint id, when conn wants one.
func hEmbedDecoy(conn net.Conn, id utls.ClientHelloID, spec *utls.ClientHelloSpec) {
	if !hWantsDecoy(conn, id) {
		return
	}
	target := decoy222.FindEmbedTarget(conn)
	hello := decoy222.ClientHello(target.DecoyName(), id, 0)
	if hello == nil {
		return
	}
	extension := uint16(0xff02 + rand.Intn(0xfc))
	if extension >= 0xffce { // the type of the old ESNI
		extension++
	}
	hInsertExtension(spec, &utls.GenericExtension{Id: extension, Data: hello})
	target.SetDecoy(hello)
}

// hInsertExtension adds extension before the padding and the pre-shared key, which stay last.
func hInsertExtension(spec *utls.ClientHelloSpec, extension utls.TLSExtension) {
	index := slices.IndexFunc(spec.Extensions, func(extension utls.TLSExtension) bool {
		switch extension.(type) {
		case *utls.UtlsPaddingExtension, utls.PreSharedKeyExtension:
			return true
		}
		return false
	})
	if index < 0 {
		index = len(spec.Extensions)
	}
	spec.Extensions = slices.Insert(spec.Extensions, index, extension)
}
