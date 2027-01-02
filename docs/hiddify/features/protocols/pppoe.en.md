# PPPoE

[فارسی](pppoe.fa.md) · [All Hiddify features](../../index.md)

PPPoE is how many DSL and fiber providers let a customer onto the line: a user name and a password, sent in
Ethernet frames to the provider's equipment. The `pppoe-client` endpoint dials such a line by itself, with no
`pppd` and no kernel module. It works on **Linux and Linux routers only**.

## Why use it

- The machine that runs Hiddify is connected to a modem in bridge mode and has to dial the line itself.
- There are several lines, and some connections should use a certain one.

When the router or the system already dials the line, this is not needed: use that connection, or choose
it with `bind_interface` (for example `ppp0`) on an outbound.

## How it gets past filtering

It does not. PPPoE is the bare line to the provider, without encryption, so the app shows it as not secure. Put a
proxy on top of it with `"detour": "<tag of the PPPoE endpoint>"`.

## How it works

- The client asks with a broadcast on `interface` for an access concentrator, opens a session with the first
  that fits, and signs in with PAP, CHAP, MS-CHAP or MS-CHAPv2, whichever the provider asks for.
- The addresses and the DNS servers come from the provider. IPv6 comes with router advertisements or DHCPv6 inside the session.
- The traffic goes through the internal network stack: no `ppp0` interface is made and the routes of the system do not change.
- A line that is silent for 20 seconds is asked for an answer (LCP echo). After three without one, about 50 seconds
  in all, the session is dialed again. So is one the provider ends.
- On stopping, the session is ended properly (PADT), so that the provider does not count it any more.
- A refused password is tried again every minute, and the status is failed until then: many providers also refuse
  while they still count the session before, for example after a power cut.

## Configuration

```json
{
  "endpoints": [
    {
      "type": "pppoe-client",
      "tag": "wan",
      "interface": "eth1",
      "username": "user@isp",
      "password": "password"
    }
  ]
}
```

| Field | Meaning | Default |
|---|---|---|
| `interface` | the Ethernet interface the modem is on; for a VLAN, its interface (`eth1.35`) | required |
| `username`, `password` | of the provider | |
| `mac_address` | the address to show to the provider, when it ties the line to a router; the interface keeps its own | that of `interface` |
| `service_name` | the service to ask for | any |
| `ac_name` | the access concentrator to use | any |
| `auth_methods` | the methods to accept: `mschapv2`, `mschap`, `chap`, `pap`, `eap-md5`, `eap-mschapv2` | all |
| `mtu` | at most 1492; less when the interface itself has less than 1500 | 1492 |
| `on_demand` | keep the line up only while the routing uses this endpoint; a connection alone does not dial it | `false` |
| `udp_timeout`, `udp_mapping`, `udp_filtering`, `udp_nat_max` | as on the other VPN endpoints | |

The provider's DNS servers are used with a DNS server of type `sstp` whose `endpoint` is the tag of this one.

## Notes

- It needs root or `CAP_NET_RAW`.
- It is in builds with the tag `with_sstp`, whose PPP it shares.
- It cannot go through a proxy: PPPoE has no server address, and works only on the Ethernet segment of the modem.
- Most providers allow one session for an account: two devices cannot dial the same one.
- MTU above 1492 (RFC 4638) and `Host-Uniq` values that a provider fixes are not supported.
- Tested with rp-pppoe 4.0 and pppd 2.5.2: PAP, CHAP, MS-CHAPv2, loss of the session and of the cable.

## See also

- [SSTP](sstp.en.md)
