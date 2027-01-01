# Private source only

[فارسی](private-source-only.fa.md) · [All Hiddify features](../index.md)

An inbound that refuses TCP connections from public addresses.

## Why use it

SOCKS and HTTP send the password in the clear. A proxy for the local network must listen on every
address, which on a router or a phone with a public address is the internet too.

## How it gets past filtering

It does not. It keeps a plaintext proxy off the internet.

## How it works

The connection is closed as it is accepted, before a byte is read or sent, so a client from outside
never gets to send its password. Loopback, private (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`)
and link-local addresses are the local network. Carrier-grade NAT (`100.64/10`) is not.

## Configuration

```json
{ "type": "mixed", "listen": "0.0.0.0", "listen_port": 1080, "private_source_only": true }
```

| Field | Type | Default | Meaning |
|---|---|---|---|
| `private_source_only` | boolean | `false` | Refuse TCP connections from public addresses. A listen field of any TCP inbound. |

## Notes

- TCP only. A route rule with `source_ip_is_private` covers UDP inbounds.

## See also

- [Live users](live-users.en.md)
