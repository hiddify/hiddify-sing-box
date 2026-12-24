# Refused QUIC stays refused

[فارسی](refused-quic.fa.md) · [All Hiddify features](../index.md)

A site that a `reject` rule refuses over QUIC stays refused when the browser tries the same
connection again. There is no option: it is always on.

## Why use it

A rule that blocks a site by its domain needs to read the domain from the first packets (`sniff`).
Chrome sends it in two packets. When the connection is refused, Chrome tries again from the same port
and sends only a part of it. The domain can not be read from that, so no rule on the domain matched,
and the blocked site opened a second later.

## How it gets past filtering

It does not. It makes your own rules hold.

## How it works

- When a `reject` rule refuses a QUIC connection, the router remembers its inbound, its source and
  destination address and port, and the rule.
- A new connection with the same values gets the answer of that rule at once, before any other rule.
- The memory ends after 30 seconds without a try, and when the rules are hot reloaded. It holds at
  most 1024 connections.
- Only QUIC that was recognized (by `sniff`) and refused by a `reject` rule is remembered.

## Configuration

There is nothing to configure. The rules need a `sniff` action before the rule on the domain:

```json
{
  "route": {
    "rules": [
      { "action": "sniff" },
      { "domain_suffix": ["example.com"], "action": "reject" }
    ]
  }
}
```

## Notes

- Another site at the same address, from the same source port and within 30 seconds, is refused too.
  This is rare, and the browser then uses TCP.
- When the very first try loses one of its two packets, it is not recognized and passes, as before.

## Sources and credits

- [Leadaxe/sing-box-lx](https://github.com/Leadaxe/sing-box-lx): the idea and the code.
