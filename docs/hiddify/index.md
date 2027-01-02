# Hiddify sing-box

[فارسی](index.fa.md)

Features and fixes in the Hiddify fork that upstream sing-box does not have. Each feature page has
an English and a Persian version.

## Features

- [TLS fragment](features/tls-fragment.en.md): split the ClientHello into small pieces with pauses, so DPI cannot read the server name; or only up to the end of the name (`sni`), with a limit on the total pause.
- [TLS tricks](features/tls-tricks.en.md): a mixed-case server name and a padding extension in the ClientHello.
- [SNI spoof without root](features/sni-spoof-fake-ttl.en.md): the `fake-ttl` spoof method and finalmask mask send a fake ClientHello with a TTL too small to reach the server, on Linux and Android without root.
- [REALITY in Hiddify](features/reality-hiddify.en.md): the post-quantum key share, the `key_share` option, ML-DSA-65 signatures, and fragmentation on REALITY.
- [PROXY protocol](features/proxy-protocol.en.md): inbounds read the PROXY protocol header, over UDP too, and the direct outbound sends it.
- [Background clock](features/background-clock.en.md): a wrong device clock is corrected from a time server without holding up the start, and the correction is remembered for the next run.
- [Adaptive processors](features/adaptive-processors.en.md): the core runs on one Go processor while it has little to do and takes more under load, which halves the CPU a QUIC, WireGuard or OpenVPN tunnel uses on macOS.
- [Network spread](features/network-spread.en.md): the TCP connections to the servers are spread over all the networks of the device (Wi-Fi, mobile data, Ethernet) at once, and a network that does not reach a server is left out.
- [Paced reads](features/paced-reads.en.md): a busy connection is read a moment later, so that each read brings a batch of packets instead of one, which saves CPU on fast downloads.
- [Read ahead](features/read-ahead.en.md): a VMess or Shadowsocks client over plain TCP reads its socket 64 KB at a time instead of in two system calls per chunk; downloads a quarter (VMess) to two thirds (Shadowsocks) faster.
- [Proxy security](features/proxy-security.en.md): every outbound and endpoint is marked secure or not secure from its options (plaintext, no cipher, weak cipher, TLS without verification), for the app to show.
- [Sunset changes](features/sunset.en.md): an old way of connecting kept for servers a client update broke, with a date the app warns from and a date it is removed.
- [Sensitive fields](features/sensitive-fields.en.md): the schema marks options that hold an address, credential, key or certificate with `x-sensitive`, the values hiddify-core encrypts in a field-encrypted config.
- [Flatpak and AppImage in process rules](features/linux-app-rules.en.md): on desktop Linux, `package_name` matches a Flatpak app by its app id and `process_path` an AppImage by its `.AppImage` file.
- [Route probe](features/route-probe.en.md): the router tells which rule and outbound a connection would get, and a DNS trace which DNS rules and servers were used, without opening it.
- [Sleep, wake and Wi-Fi rules](features/sleep-wake-wifi.en.md): on desktop Linux the network is paused and reset around a sleep from logind's signal, as on Windows, and a Wi-Fi rule added by hot reload starts the Wi-Fi monitor.
- [Log rotation](features/log-rotation.en.md): each run writes its own log file, the last ones are kept zipped, and all of them together stay under `output_max_size`.
- [Half-closed connections](features/half-closed-connections.en.md): a connection with one side finished and no data for 2 minutes is closed.
- [Refused QUIC](features/refused-quic.en.md): a QUIC site refused by a rule stays refused when the browser repeats the connection.
- [Private source only](features/private-source-only.en.md): an inbound that refuses public addresses, for a plaintext proxy on the local network.
- [Live users](features/live-users.en.md): a hot reload that changes only the users of a server, or the peers of a WireGuard one, adds and removes them without disconnecting anybody else.

## Protocols

- [WARP](features/protocols/warp.en.md): Cloudflare WARP over WireGuard, AmneziaWG or MASQUE, with free account registration, noise packets and an endpoint scanner that fails over per network.
- [WARP scanner and noise](features/protocols/warp-scanner.en.md): how the endpoint scanner, the noise modes and presets (DNS, QUIC, SIP, random), the noise search and auto mode find a way through.
- [WARP over MASQUE](features/protocols/warp-masque.en.md): the standalone `masque` outbound for WARP over HTTP/3, HTTP/2 or both, with a device enrolled elsewhere; to register one, use the `warp` endpoint with `mode` `masque`; for a self-hosted MASQUE server, use upstream `masque-client`, or a `masque-server` whose users have a key.
- [AmneziaWG](features/protocols/amneziawg.en.md): WireGuard with junk packets, padded handshakes and custom message types that defeat WireGuard fingerprinting.
- [WireGuard: Hiddify additions](features/protocols/wireguard-hiddify.en.md): noise packets before handshakes, per-peer user names, socket recovery, port rotation and UDP fragmentation on by default.
- [WireGuard outbound (legacy format)](features/protocols/wireguard-legacy.en.md): the old WireGuard outbound that upstream removed, kept so old configs still load.
- [VLESS encryption](features/protocols/vless-encryption.en.md): Xray's post-quantum VLESS encryption, with Vision over it even without TLS.
- [Sudoku](features/protocols/sudoku.en.md): an encrypted TCP proxy that sends its bytes as sudoku clues, so traffic looks like text or has low randomness, with optional HTTP tunnels (build tag `with_sudoku`).
- [Mieru](features/protocols/mieru.en.md): a fully encrypted, padded proxy over TCP or UDP port ranges with no fixed pattern.
- [Tailscale](features/protocols/tailscale.en.md): a failed start stops only the Tailscale endpoint, a corrupt state file is set aside, and the control connection uses port 443.
- [Juicity](features/protocols/juicity.en.md): the QUIC proxy of dae, with TUIC-style authentication and UDP in reliable streams or, with `underlay`, as datagrams beside QUIC, as an outbound and an inbound that work with the reference server and client.
- [ShadowQUIC](features/protocols/shadowquic.en.md): a QUIC proxy whose JLS handshake passes for a real web site and authenticates by password, with no certificate; an outbound that reads `sq://` links, and an inbound that imitates any HTTP/3 site.
- [TrustTunnel](features/protocols/trusttunnel.en.md): proxy traffic as HTTP CONNECT streams over HTTP/2 or HTTP/3.
- [SSH](features/protocols/ssh.en.md): an SSH server inbound for port forwarding, plus UDP over TCP and a background connection for the SSH outbound.
- [OpenConnect](features/protocols/openconnect.en.md): the client of Cisco AnyConnect, ocserv, GlobalProtect, Fortinet, F5, Pulse and Juniper servers from upstream, which says why it cannot sign in, with `openconnect://` links in hiddify-core
- [SSTP](features/protocols/sstp.en.md): the SSTP client endpoint (VPN inside HTTPS) from upstream, built in with `with_sstp`, with `sstp://` links in hiddify-core; a custom `path` and a server without TLS for use behind an HTTPS proxy.
- [DHCP server](features/dhcp-server.en.md): the `dhcp-server` service gives the devices behind a Linux router their addresses.
- [PPPoE](features/protocols/pppoe.en.md): the `pppoe-client` endpoint dials a provider's line on Linux and routers by itself, with no `pppd`.
- [Psiphon](features/protocols/psiphon.en.md): connect through the Psiphon network with no server of your own, pick the exit country, and front through the CDN edges a scanner finds on your network.
- [DNSTT](features/protocols/dnstt.en.md): carry traffic inside DNS queries through public resolvers, which it finds by itself.
- [MasterDNS](features/protocols/masterdns.en.md): the MasterDnsVPN tunnel over public resolvers, with a small header, packet duplication over several resolvers and MTU tests; the server connects to the destination itself.
- [Soar](features/protocols/soar.en.md): Lantern's DNS tunnel, every resolver a path of its own with fast loss recovery and resolver discovery, through the smart pool by default; `soar://` links.
- [GooseRelay](features/protocols/gooserelay.en.md): send traffic through Google Apps Script to your own server, so the network sees only HTTPS to Google.
- [Hysteria2 as a WebRTC call](features/protocols/hysteria2-webrtc.en.md): the obfs and finalmask `webrtc` makes the UDP flow look like a browser's video call, for servers of mihomo and Aetheria too.
- [Call tunnel](features/protocols/call.en.md): carry proxy traffic inside a video call on VK, Blink, Telemost, Dion, WB Stream or Bitrix24, so it looks like a call to an allowed domestic service; not tested end to end (build tag `with_call`).
- [Tunnel](features/protocols/tunnel.en.md): a reverse tunnel that reaches machines behind NAT through a public server.
- [Bond](features/protocols/bond.en.md): split each connection over several outbounds at once and join it on the server, to add up throttled connections (build tag `with_bond`).

## Transports

- [XHTTP](features/transports/xhttp.en.md): Xray's XHTTP transport with its modes, padding, placements, XMUX, split download and the HTTP/2 of Chrome.
- [mKCP](features/transports/kcp.en.md): Xray 26's mKCP over UDP for lossy or TCP-throttled networks, hidden by finalmask UDP masks (build tag `with_kcp`).
- [XDRIVE](features/transports/xdrive.en.md): Xray's storage transport, a VLESS connection carried in files on Google Drive, S3, a database or another storage service, so the client never contacts the server (build tag `with_xdrive`).
- [Raw transport](features/transports/raw.en.md): the `raw` transport, so configs converted from Xray load.
- [Custom gRPC paths](features/transports/grpc-custom-path.en.md): Xray-style multi-segment gRPC paths in `service_name`.
- [finalmask](features/transports/finalmask.en.md): Xray's finalmask masks (fragment, noise, header-custom, tsudoku, xdns over UDP, TCP or DoH, udphop, merge, oob, decoy222, ghost, tcp-reset, fakehost2 and more) on every connection an outbound dials.
- [mend](features/transports/mend.en.md): repairs the packets a bad line loses, for any proxy, with one setting on both ends; also carries proxies over TCP on UDP (draft, off by default).
- [Shadowsocks simple-obfs server](features/transports/shadowsocks-obfs.en.md): a simple-obfs server on Shadowsocks inbounds, with a decoy when obfs or login fails.
- [rmux](features/transports/rmux.en.md): one more multiplex protocol for many connections in one, next to smux, yamux and h2mux.
- [Multiplex: Hiddify additions](features/transports/multiplex-hiddify.en.md): yamux streams let their window grow to 1 MB, so a fast download through one stream is not stopped every 256 KB.

## DNS

- [DNS group](features/dns/dns-group.en.md): ask several DNS servers at once, in turn, or stick to the one that works, and drop poisoned answers.
- [DNS rules: bypass_if_failed](features/dns/dns-bypass-if-failed.en.md): when a DNS rule's server fails, the query goes on to the next matching rule.
- [Smart resolver pool](features/dns/smart-dns-pool.en.md): the resolver pool each DNS tunnel outbound runs for itself with `smart_pool`, shared by DNSTT, MasterDNS and Soar, with `auto` resolvers, saved scores and DoT/DoH.
- [DNSCrypt (SDNS stamps)](features/dns/sdns.en.md): the `sdns` server, which sends encrypted queries to a DNSCrypt resolver given by its stamp.
- [sslip.io names](features/dns/sslip-hosts.en.md): the `hosts` server answers `sslip.io` names with the address written in the name.
- [IPv6 by outbound](features/dns/ipv6-by-outbound.en.md): IPv6 only through outbounds known to carry it, verified at the URL test and learned from the connections; a connection an outbound cannot carry is carried over IPv4 inside, so no app sees it die.

## Groups and monitoring

- [Balancer](features/groups/balancer.en.md): spread connections over members by round robin, lowest delay, consistent hashing, sticky sessions or a sticky pool.
- [Fallback](features/groups/fallback.en.md): try members in order and skip one that failed for a while.
- [URL test: Hiddify additions](features/groups/urltest.en.md): more test URLs, a `failover` mode, and a move to another member on the first failed connection.
- [Monitoring](features/groups/monitoring.en.md): background tests of every outbound for delay and exit IP, which feed the groups. Set `failure_check.disable_comparison` to skip new cross-outbound failure comparisons.
- [Lazy outbounds and keep top](features/groups/keep-top.en.md): outbounds created when first used and closed when idle, and only the fastest few of them in use, found a few at a time, so a profile of hundreds of proxies fits in the memory of a phone.
- [Unified delay](features/groups/unified-delay.en.md): URL tests time one HTTP round trip on an open connection, so delays compare across protocols.

## For app developers

- [App considerations](app_considerations.md): what hiddify-app and hiddify-core need to change or know because of the v5 work.

## Credits

Hiddify's features build on these projects. Each feature page names what it takes from them, under "Sources and credits". Thanks to their authors.

- [SagerNet/sing-box](https://github.com/SagerNet/sing-box): the upstream this fork is built on.
- [shtorm-7/sing-box-extended](https://github.com/shtorm-7/sing-box-extended): call tunnel, bond, fallback, Sudoku, rmux.
- [Leadaxe/sing-box-lx](https://github.com/Leadaxe/sing-box-lx): URL test additions, REALITY `key_share`, MASQUE failover, DNS group modes.
- [reF1nd/sing-box](https://github.com/reF1nd/sing-box): DNS group, WireGuard recovery and other fixes.
- [kyochikuto/sing-box-plus](https://github.com/kyochikuto/sing-box-plus): the WARP scanner's WireGuard probe.
- [XTLS/Xray-core](https://github.com/XTLS/Xray-core): XHTTP, mKCP, XDRIVE, finalmask, VLESS encryption.
- [patterniha/Xray-core](https://github.com/patterniha/Xray-core): the `merge`, `oob` and `decoy222` masks.
- [PoriyaVali/mirage](https://github.com/PoriyaVali/mirage): the `mirage` mask.
- [amnezia-vpn/amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go): AmneziaWG.
- [enfein/mieru](https://github.com/enfein/mieru): Mieru.
- [SUDOKU-ASCII/sudoku](https://github.com/SUDOKU-ASCII/sudoku): the Sudoku protocol.
- [juicity/juicity](https://github.com/juicity/juicity): the Juicity protocol.
- [ExclaveNetwork/sing-juicity](https://github.com/ExclaveNetwork/sing-juicity): the Juicity library that Hiddify's is ported from.
- [spongebob888/shadowquic](https://github.com/spongebob888/shadowquic): the ShadowQUIC protocol.
- [ExclaveNetwork/sing-shadowquic](https://github.com/ExclaveNetwork/sing-shadowquic): the ShadowQUIC client that Hiddify's is copied from.
- [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo): the ShadowQUIC server that Hiddify's inbound is ported from.
- [TrustTunnel/TrustTunnel](https://github.com/TrustTunnel/TrustTunnel): the TrustTunnel protocol.
- [xchacha20-poly1305/sing-trusttunnel](https://github.com/xchacha20-poly1305/sing-trusttunnel): the TrustTunnel library.
- [Psiphon-Labs/psiphon-tunnel-core](https://github.com/Psiphon-Labs/psiphon-tunnel-core): Psiphon.
- [dnstt](https://www.bamsoftware.com/software/dnstt/): the original DNSTT.
- [net2share/vaydns](https://github.com/net2share/vaydns): the DNSTT client.
- [masterking32/MasterDnsVPN](https://github.com/masterking32/MasterDnsVPN): MasterDNS.
- [getlantern/soar](https://github.com/getlantern/soar): Soar.
- [Kianmhz/GooseRelayVPN](https://github.com/Kianmhz/GooseRelayVPN): GooseRelay.
- [kulikov0/headless-client](https://github.com/kulikov0/headless-client): Chrome fingerprints for the call tunnel.
- [Diniboy1123/connect-ip-go](https://github.com/Diniboy1123/connect-ip-go): CONNECT-IP for WARP over MASQUE.
- [Leadaxe/utls-lx](https://github.com/Leadaxe/utls-lx): current browser TLS fingerprints.
- [ameshkov/dnscrypt](https://github.com/ameshkov/dnscrypt): DNSCrypt.
- [pires/go-proxyproto](https://github.com/pires/go-proxyproto): the PROXY protocol.
- [shadowsocks/simple-obfs](https://github.com/shadowsocks/simple-obfs): simple-obfs.
- [CluvexStudio/psiphon-tunnel-core](https://github.com/CluvexStudio/psiphon-tunnel-core) (branch `shirokhorshid`): the Psiphon tunnel core built in, with its CDN fronted protocols, CDN fronting scan and edge lists.
- [CluvexStudio/Aether](https://github.com/CluvexStudio/Aether): Psiphon's protocol choices as the first hop and behind a proxy.
- [patterniha/MITM-DomainFronting](https://github.com/patterniha/MITM-DomainFronting): server names in the CDN edge lists.
- [Psiphon-Labs/psiphon-tls](https://github.com/Psiphon-Labs/psiphon-tls) and [Psiphon-Labs/quic-go](https://github.com/Psiphon-Labs/quic-go): Psiphon's TLS and QUIC.
- [Diniboy1123/usque](https://github.com/Diniboy1123/usque): WARP over MASQUE.
- [shtorm-7/sing-dns](https://github.com/shtorm-7/sing-dns) and [shtorm-7/dnscrypt](https://github.com/shtorm-7/dnscrypt): the forks sing-box-extended uses.
- [starifly/sing-vmess](https://github.com/starifly/sing-vmess): VLESS encryption.
- [refraction-networking/utls](https://github.com/refraction-networking/utls) and [metacubex/utls](https://github.com/metacubex/utls): TLS fingerprints.
- [GFW-knocker](https://github.com/GFW-knocker): the WireGuard noise packets, the `ghost`, `tcp-reset` and `fakehost2` finalmasks, the packets of the `noise` one, the `packetLocal` mode of `udphop`, WireGuard port rotation, and MASQUE with a browser fingerprint and a server for clients with a key.
- [cretz/bine](https://github.com/cretz/bine): the embedded Tor.
- [xtaci/kcp-go](https://github.com/xtaci/kcp-go): mKCP.
- [Pion](https://github.com/pion): WebRTC for the call tunnel.
- [WireGuard](https://git.zx2c4.com/wireguard-go), [Tailscale](https://github.com/tailscale/tailscale), [gVisor](https://github.com/google/gvisor), [quic-go](https://github.com/quic-go/quic-go) and [miekg/dns](https://github.com/miekg/dns): what sing-box builds on.

## Bug fixes

- [v5 bug fixes](bugfix/v5.en.md): bugs fixed on top of sing-box v1.15, newest first, each with its commit.
