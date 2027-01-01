# Private source only

[فارسی](private-source-only.fa.md) · [All Hiddify features](../index.md)

An inbound that takes nothing from public addresses, or only what comes from the addresses you list.

## Why use it

SOCKS and HTTP send the password in the clear. A proxy for the local network must listen on every
address, which on a router or a phone with a public address is the internet too.

## How it gets past filtering

It does not. It keeps a plaintext proxy off the internet.

## How it works

The connection is closed as it is accepted, before a byte is read or sent, so a client from outside
never gets to send its password. A UDP packet is dropped without an answer, so a QUIC server does not show that it is
there. Loopback, private (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`)
and link-local addresses are the local network. Carrier-grade NAT (`100.64/10`) is not.

## Configuration

```json
{ "type": "mixed", "listen": "0.0.0.0", "listen_port": 1080, "private_source_only": true }
```

| Field | Type | Default | Meaning |
|---|---|---|---|
| `private_source_only` | boolean | `false` | Take nothing from public addresses, TCP or UDP. A listen field of any inbound. |
| `allowed_source_ips` | list of prefixes | any | Take nothing from other addresses than these. A listen field of any inbound, also of an IKEv2 server, where route rules see the client's address in the tunnel only. |

## Notes

- With both, an address has to pass both.
- Behind a router or a tunnel that puts its own address in place of the client's, every client looks local.

## See also

- [Live users](live-users.en.md)
