/*
Copyright (C) 2025 dyhkwong

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.
*/

// Package juicity is the Juicity protocol (https://github.com/juicity/juicity) on sing-box's own
// QUIC and TLS, as TUIC and Hysteria2 are.
//
// It is ported from github.com/exclavenetwork/sing-juicity by dyhkwong (commit 85247ea), itself
// modelled on sing-quic's TUIC. Changes by Hiddify: the sing-quic API of this sing-box version,
// more connections when the server's stream limit is reached (required by the Juicity
// specification), a default keep-alive, a guarded first write, and the pinned certificate chain
// hash of the reference client.
package juicity

import (
	"crypto/sha256"

	"github.com/sagernet/sing/common/metadata"
)

const (
	Version = 0
)

const (
	CommandAuthenticate = 0
)

const (
	NetworkTCP = 1
	NetworkUDP = 3
)

const AuthenticateLen = 2 + 16 + 32

// ALPN is the only application protocol a Juicity server accepts.
const ALPN = "h3"

// The Juicity specification says 0, 1 and 2 for IPv4, IPv6 and domain. The reference server and
// client use the Trojan values below, and those are what is on the wire.
var AddressSerializer = metadata.NewSerializer(
	metadata.AddressFamilyByte(0x01, metadata.AddressFamilyIPv4),
	metadata.AddressFamilyByte(0x04, metadata.AddressFamilyIPv6),
	metadata.AddressFamilyByte(0x03, metadata.AddressFamilyFqdn),
)

// CertChainHash is the hash that the reference `juicity-server generate-certchain-hash` prints and
// that `pinned_certchain_sha256` holds: the SHA-256 of the leaf certificate, then for every next
// certificate of the chain the SHA-256 of (hash so far + SHA-256 of that certificate).
func CertChainHash(rawCerts [][]byte) []byte {
	var chainHash []byte
	for _, rawCert := range rawCerts {
		certHash := sha256.Sum256(rawCert)
		if chainHash == nil {
			chainHash = certHash[:]
			continue
		}
		nextHash := sha256.Sum256(append(chainHash, certHash[:]...))
		chainHash = nextHash[:]
	}
	return chainHash
}
