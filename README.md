# Hiddify sing-box

The core of [Hiddify](https://github.com/hiddify/hiddify-app): [sing-box](https://github.com/SagerNet/sing-box)
(v1.15) with the protocols, transports and fixes that make it work on censored networks.

**Documentation:** [docs/hiddify](docs/hiddify/index.md) · [فارسی](docs/hiddify/index.fa.md). Every
feature below has a page there, in English and Persian, with what it is, how it gets past
filtering and every option. Upstream sing-box options are documented at
[sing-box.sagernet.org](https://sing-box.sagernet.org).

## Thanks to sing-box

Everything here stands on [sing-box](https://github.com/SagerNet/sing-box), by
[nekohasekai (世界)](https://github.com/nekohasekai) and the
[sing-box contributors](https://github.com/SagerNet/sing-box/graphs/contributors). The design of
sing-box, its routing, DNS, inbounds and outbounds, TUN stack and the libraries around it
(sing, sing-tun, sing-quic, sing-mux and more) make a fork like this possible at all. Hiddify keeps
its changes small and close to upstream so it can follow every sing-box release. Thank you.

## Features

### WARP and WireGuard

- [WARP](docs/hiddify/features/protocols/warp.en.md): Cloudflare WARP with no account setup, over
  WireGuard, AmneziaWG or MASQUE, or `auto` (the fastest that answers); an endpoint scanner with
  per-network scores and failover, noise presets and a noise search, a stealth scan, a pool of
  registered devices that is only renewed when Cloudflare refuses one, and the WireGuard peer
  through a public NAT64 behind a detour.
- [WARP scanner and noise](docs/hiddify/features/protocols/warp-scanner.en.md): how the scanner,
  the noise presets (DNS, QUIC, SIP, random), the noise search and auto mode work together. The same
  scanner finds the CDN edges [Psiphon](docs/hiddify/features/protocols/psiphon.en.md) fronts through.
- [WARP over MASQUE](docs/hiddify/features/protocols/warp-masque.en.md): the `masque` outbound for
  WARP over HTTP/3 or HTTP/2, with a device already enrolled (`device`, no API); the `warp`
  endpoint registers devices and takes a link's device as `masque.device`. A list of server names
  (or none), a STUN opener ahead of HTTP/3, a check that data flows, and an exit abroad at full
  speed: the handshake through another outbound, then the connection moved to the direct line.
- [AmneziaWG](docs/hiddify/features/protocols/amneziawg.en.md): AmneziaWG 3.1, with the QUIC
  masquerade.
- [WireGuard additions](docs/hiddify/features/protocols/wireguard-hiddify.en.md): noise before
  handshakes (random, QUIC Initials, AmneziaWG-style DNS, QUIC and SIP templates), socket recovery,
  per-peer users.
- [WireGuard outbound (legacy format)](docs/hiddify/features/protocols/wireguard-legacy.en.md).

### Protocols

- [VLESS encryption](docs/hiddify/features/protocols/vless-encryption.en.md),
  [Sudoku](docs/hiddify/features/protocols/sudoku.en.md),
  [Mieru](docs/hiddify/features/protocols/mieru.en.md),
  [Tailscale](docs/hiddify/features/protocols/tailscale.en.md),
  [Juicity](docs/hiddify/features/protocols/juicity.en.md),
  [ShadowQUIC](docs/hiddify/features/protocols/shadowquic.en.md),
  [TrustTunnel](docs/hiddify/features/protocols/trusttunnel.en.md),
  [SSH](docs/hiddify/features/protocols/ssh.en.md),
  [OpenConnect (AnyConnect)](docs/hiddify/features/protocols/openconnect.en.md),
  [SSTP](docs/hiddify/features/protocols/sstp.en.md) with a custom path and behind an HTTPS proxy,
  [PPPoE](docs/hiddify/features/protocols/pppoe.en.md) and a [DHCP server](docs/hiddify/features/dhcp-server.en.md) on Linux and routers,
  [Psiphon](docs/hiddify/features/protocols/psiphon.en.md),
  [DNSTT](docs/hiddify/features/protocols/dnstt.en.md),
  [MasterDNS](docs/hiddify/features/protocols/masterdns.en.md),
  [Soar](docs/hiddify/features/protocols/soar.en.md),
  [GooseRelay](docs/hiddify/features/protocols/gooserelay.en.md),
  [Hysteria2 as a WebRTC call](docs/hiddify/features/protocols/hysteria2-webrtc.en.md),
  [Call tunnel](docs/hiddify/features/protocols/call.en.md),
  [Tunnel](docs/hiddify/features/protocols/tunnel.en.md),
  [Bond](docs/hiddify/features/protocols/bond.en.md).

### Transports and TLS

- [XHTTP](docs/hiddify/features/transports/xhttp.en.md),
  [mKCP](docs/hiddify/features/transports/kcp.en.md),
  [XDRIVE](docs/hiddify/features/transports/xdrive.en.md),
  [raw](docs/hiddify/features/transports/raw.en.md),
  [custom gRPC paths](docs/hiddify/features/transports/grpc-custom-path.en.md),
  [finalmask](docs/hiddify/features/transports/finalmask.en.md),
  [Shadowsocks simple-obfs server](docs/hiddify/features/transports/shadowsocks-obfs.en.md),
  [rmux](docs/hiddify/features/transports/rmux.en.md).
- [TLS fragment](docs/hiddify/features/tls-fragment.en.md),
  [TLS tricks](docs/hiddify/features/tls-tricks.en.md),
  [SNI spoof without root](docs/hiddify/features/sni-spoof-fake-ttl.en.md) (`fake-ttl`),
  [REALITY additions](docs/hiddify/features/reality-hiddify.en.md) (post-quantum key share,
  `key_share`, fragmentation, Firefox 148 and Safari 26.3 fingerprints),
  [PROXY protocol](docs/hiddify/features/proxy-protocol.en.md).

### DNS

- [DNS group](docs/hiddify/features/dns/dns-group.en.md),
  [bypass_if_failed](docs/hiddify/features/dns/dns-bypass-if-failed.en.md),
  [smart resolver pool](docs/hiddify/features/dns/smart-dns-pool.en.md),
  [DNSCrypt (SDNS)](docs/hiddify/features/dns/sdns.en.md),
  [sslip.io names](docs/hiddify/features/dns/sslip-hosts.en.md),
  [IPv6 by outbound](docs/hiddify/features/dns/ipv6-by-outbound.en.md).

### Groups and monitoring

- [Balancer](docs/hiddify/features/groups/balancer.en.md) (round robin, lowest delay, consistent
  hashing, sticky sessions, sticky pool),
  [fallback](docs/hiddify/features/groups/fallback.en.md),
  [URL test additions](docs/hiddify/features/groups/urltest.en.md) (more test URLs, failover mode,
  dial penalties),
  [monitoring](docs/hiddify/features/groups/monitoring.en.md) with a connection status for every
  outbound and optional isolation of failure checks, [lazy outbounds and keep top](docs/hiddify/features/groups/keep-top.en.md) (only the
  fastest few proxies of a large profile exist and are tested),
  [unified delay](docs/hiddify/features/groups/unified-delay.en.md).
- [Proxy security](docs/hiddify/features/proxy-security.en.md): every outbound and endpoint is
  marked secure or not secure from its options, with the reason (plaintext, no cipher, weak
  cipher, TLS without verification).
- [Sunset changes](docs/hiddify/features/sunset.en.md): an old way of connecting is kept for
  servers a client update broke, the app warns their users from a date, and it is removed on
  another (REALITY without `key_share` is `auto` until 2027-03-15).
- [Sensitive fields](docs/hiddify/features/sensitive-fields.en.md): the schema marks options that
  hold an address, credential, key or certificate with `x-sensitive`, for field-by-field config
  encryption.
- [Flatpak and AppImage in process rules](docs/hiddify/features/linux-app-rules.en.md): on desktop
  Linux, `package_name` matches a Flatpak app by its app id and `process_path` an AppImage by its
  `.AppImage` file.
- [Route probe](docs/hiddify/features/route-probe.en.md): the router tells which rule and
  outbound a connection would get, and which DNS rules and servers it used, without opening it.
- [Background clock](docs/hiddify/features/background-clock.en.md): a wrong device clock is corrected
  from a time server without holding up the start, and remembered for the next run.
- [Sleep, wake and Wi-Fi rules](docs/hiddify/features/sleep-wake-wifi.en.md): on desktop Linux the
  network is paused and reset around a sleep, from logind's signal, and a Wi-Fi rule added by hot
  reload starts the Wi-Fi monitor.
- [Private source only](docs/hiddify/features/private-source-only.en.md): an inbound that refuses public addresses.
- [Live users](docs/hiddify/features/live-users.en.md): a hot reload adds and removes the users of a
  running server, WireGuard peers and VPN users (OpenVPN, SSTP, IKEv2, MASQUE) too, without disconnecting anybody else.
- [Log rotation](docs/hiddify/features/log-rotation.en.md): each run writes its own log file, the last
  ones are kept zipped, and all of them together stay under one size.

### Performance

- [Adaptive processors](docs/hiddify/features/adaptive-processors.en.md): the core runs on one Go
  processor while it has little to do and takes more under load, about half the CPU for a QUIC,
  WireGuard or OpenVPN tunnel on macOS.
- [Network spread](docs/hiddify/features/network-spread.en.md): the TCP connections to the servers are
  spread over all the networks of the device at once (Wi-Fi, mobile data, Ethernet).
- [Paced reads](docs/hiddify/features/paced-reads.en.md): a busy connection is read a moment
  later, so that each read brings a batch of packets instead of one.
- [Read ahead](docs/hiddify/features/read-ahead.en.md): a VMess or Shadowsocks client over plain
  TCP reads its socket 64 KB at a time, not in two system calls per chunk.
- [Multiplex: Hiddify additions](docs/hiddify/features/transports/multiplex-hiddify.en.md): yamux
  streams let their window grow to 1 MB.

### Fixes

Many crash, leak and stability fixes on top of sing-box, each with its commit:
[bug-fix log](docs/hiddify/bugfix/v5.en.md). What hiddify-app and hiddify-core need to know:
[app considerations](docs/hiddify/app_considerations.md).

## Building

```bash
git clone --recursive https://github.com/hiddify/hiddify-sing-box
cd hiddify-sing-box
make          # Go 1.27.3 or newer
```

The forks of dependencies live under `replace/` as git submodules, so clone with `--recursive`
(or run `git submodule update --init --recursive`). The default build tags are in the `Makefile`,
including the optional `with_kcp`, `with_sudoku`, `with_bond`, `with_call` and `with_xdrive`;
`with_tailscale` adds another optional feature.

## Contributing

Read [AGENTS.md](AGENTS.md) first; it holds for people and AI agents alike. In short: read the
Hiddify docs, keep changes to upstream files small (`h_*.go` files, `//H` on changed lines),
improve an existing feature rather than add an overlapping one, test, document in English and
Persian, list the feature here, and rebase on the latest `v5` before opening a pull request. The
step-by-step procedure is the [hiddify-feature skill](.agents/skills/hiddify-feature/SKILL.md).

## Credits

Besides sing-box, this fork takes work from other forks and projects. Thank you to all of them:

- [shtorm-7/sing-box-extended](https://github.com/shtorm-7/sing-box-extended): the base of this
  fork, with AmneziaWG, WARP, tunneling, Mieru, XHTTP, SDNS, unified delay, mKCP, Sudoku, Bond, the
  call tunnel and the fallback group, and its forks of
  [sing-dns](https://github.com/shtorm-7/sing-dns) and
  [dnscrypt](https://github.com/shtorm-7/dnscrypt).
- [Leadaxe/sing-box-lx](https://github.com/Leadaxe/sing-box-lx): many fixes and specs, the
  AmneziaWG 3.x masquerade, the DNS group modes, URL-test penalties and failover, the sticky pool,
  REALITY `key_share`, MASQUE `vhttp`, and [utls-lx](https://github.com/Leadaxe/utls-lx) for the
  Firefox 148 and Safari 26.3 fingerprints.
- [reF1nd/sing-box](https://github.com/reF1nd/sing-box): crash and stability fixes (Trojan, DNS
  deduplication and cache, Shadowsocks 2022, the HTTP transport, FakeIP, MASQUE, resolved).
- [kyochikuto/sing-box-plus](https://github.com/kyochikuto/sing-box-plus): the WARP endpoint
  scanner and QUIC noise, and TLS fragmentation methods.
- [starifly/sing-vmess](https://github.com/starifly/sing-vmess): VLESS encryption.
- [Diniboy1123/usque](https://github.com/Diniboy1123/usque) and
  [connect-ip-go](https://github.com/Diniboy1123/connect-ip-go): WARP over MASQUE.
- [amnezia-vpn/amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go): AmneziaWG.
- [refraction-networking/utls](https://github.com/refraction-networking/utls) and
  [metacubex/utls](https://github.com/metacubex/utls): TLS fingerprints.
- [Psiphon-Labs](https://github.com/Psiphon-Labs): Psiphon, with its
  [psiphon-tls](https://github.com/Psiphon-Labs/psiphon-tls) and
  [quic-go](https://github.com/Psiphon-Labs/quic-go) forks.
- [CluvexStudio/psiphon-tunnel-core](https://github.com/CluvexStudio/psiphon-tunnel-core) (branch
  `shirokhorshid`, after Shir o Khorshid): the Psiphon tunnel core built in, with the CDN fronted
  protocols, the CDN fronting scan and its edge lists.
- [CluvexStudio/Aether](https://github.com/CluvexStudio/Aether): the Psiphon protocol choices as
  the first hop and behind a proxy, and the case for the CDN edge scanner.
- [patterniha/MITM-DomainFronting](https://github.com/patterniha/MITM-DomainFronting): server names
  in the CDN edge lists.
- [bamsoftware dnstt](https://www.bamsoftware.com/software/dnstt/): the original DNSTT.
- [enfein/mieru](https://github.com/enfein/mieru): Mieru.
- [SUDOKU-ASCII/sudoku](https://github.com/SUDOKU-ASCII/sudoku): the Sudoku protocol.
- [juicity/juicity](https://github.com/juicity/juicity) and
  [ExclaveNetwork/sing-juicity](https://github.com/ExclaveNetwork/sing-juicity): Juicity.
- [spongebob888/shadowquic](https://github.com/spongebob888/shadowquic) and
  [ExclaveNetwork/sing-shadowquic](https://github.com/ExclaveNetwork/sing-shadowquic): ShadowQUIC; the server is ported
  from [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo).
- [TrustTunnel/TrustTunnel](https://github.com/TrustTunnel/TrustTunnel) and
  [xchacha20-poly1305/sing-trusttunnel](https://github.com/xchacha20-poly1305/sing-trusttunnel):
  TrustTunnel.
- [kulikov0/headless-client](https://github.com/kulikov0/headless-client) and
  [Pion](https://github.com/pion): the call tunnel.
- [ameshkov/dnscrypt](https://github.com/ameshkov/dnscrypt): DNSCrypt.
- [pires/go-proxyproto](https://github.com/pires/go-proxyproto): the PROXY protocol.
- [shadowsocks/simple-obfs](https://github.com/shadowsocks/simple-obfs): simple-obfs.
- [cretz/bine](https://github.com/cretz/bine): the embedded Tor.
- [xtaci/kcp-go](https://github.com/xtaci/kcp-go): mKCP.
- [WireGuard](https://git.zx2c4.com/wireguard-go), [Tailscale](https://github.com/tailscale/tailscale),
  [gVisor](https://github.com/google/gvisor), [quic-go](https://github.com/quic-go/quic-go) and
  [miekg/dns](https://github.com/miekg/dns), which sing-box builds on too.
- [net2share/vaydns](https://github.com/net2share/vaydns): DNSTT.
- [masterking32/MasterDnsVPN](https://github.com/masterking32/MasterDnsVPN): MasterDNS.
- [getlantern/soar](https://github.com/getlantern/soar): Soar.
- [kianmhz/GooseRelayVPN](https://github.com/kianmhz/GooseRelayVPN): GooseRelay.
- [GFW-knocker](https://github.com/GFW-knocker): the WireGuard noise packets, the `ghost`, `tcp-reset` and `fakehost2` finalmasks, the packets of the `noise` one, the `packetLocal` mode of `udphop`, WireGuard port rotation, and MASQUE with a browser fingerprint and a server for clients with a key.
- [XTLS/Xray-core](https://github.com/XTLS/Xray-core): XHTTP, mKCP, XDRIVE, finalmask, VLESS
  encryption and REALITY, which the matching features here follow and are tested against.
- [patterniha/Xray-core](https://github.com/patterniha/xray-core): the `merge` finalmask and the
  `oob` and `Decoy222` dial modes.
- [PoriyaVali/mirage](https://github.com/PoriyaVali/mirage): the `mirage` finalmask (MIT).

## License

```
Copyright (C) 2022 by nekohasekai <contact-sagernet@sekai.icu>

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <http://www.gnu.org/licenses/>.

In addition, no derivative work may use the name or imply association
with this application without prior consent.
```
