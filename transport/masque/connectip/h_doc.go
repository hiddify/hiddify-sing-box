// Package connectip is CONNECT-IP (RFC 9484), with Cloudflare's variant of it for WARP over HTTP/3
// and HTTP/2, for the client of transport/masque.
//
// It is a copy of github.com/Diniboy1123/connect-ip-go at commit
// 430de37ff9657bea64c065e4782b0a07d12cba5e (a fork of github.com/quic-go/connect-ip-go, up to its commit dc5f4ce), under the MIT
// licence in LICENSE. It is a package of this module, and not a module in replace/, because a
// replace directive has no effect in the modules that import sing-box.
//
// Differences from the source, to repeat when a newer version is copied:
//   - it imports github.com/sagernet/quic-go instead of github.com/quic-go/quic-go;
//   - left out, as nothing here uses them: the qlog events, Transport (transport/masque dials QUIC
//     itself), the DNS_ASSIGN and PREF64 capsules (skipped like any unknown capsule) and the fuzz
//     tests;
//   - our changes, in h_*.go and on lines marked //H.
package connectip
