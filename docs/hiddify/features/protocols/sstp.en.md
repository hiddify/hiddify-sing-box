# SSTP client

[فارسی](sstp.fa.md) · [All Hiddify features](../../index.md)

SSTP (Secure Socket Tunneling Protocol) is a Microsoft VPN that carries PPP inside one HTTPS
connection. The `sstp-client` endpoint comes from upstream sing-box (the `sing-sstp` library).
Hiddify builds it in with the `with_sstp` tag, and hiddify-core imports `sstp://` links.
This page covers only the Hiddify side.

## Why use it

- Your provider or company gives you an SSTP server (Windows RRAS, SoftEther, Mikrotik).
- You need a VPN that looks like HTTPS on port 443.

## How it gets past filtering

The tunnel runs inside TLS to a normal HTTPS port, so a filter sees a TLS connection. `sni` can
name another host than the server. The TLS client is the usual one, so `tls.utls` and the
other TLS options work. A filter that blocks by IP or that inspects the SSTP handshake inside TLS
can still block it.

## How it works

- Endpoint type `sstp-client`; options as in upstream: `server`, `server_port` (443), `username`,
  `password`, `host` (the name the server expects in the request), `auth_methods`
  (`mschapv2`, `mschap`, `pap`, `chap`, `eap-tls`), `mppe`, `tls` (always on) and the usual dial options.
- `with_sstp` is in `TAGS` in the Makefile.
- A link `sstp://user:pass@host:port?sni=&insecure=1&auth=mschapv2,mschap&mppe=1&host=#name`
  becomes this endpoint in hiddify-core (ray2sing). The port is 443 when it is left out;
  `sni` is the host when it is left out; `insecure=1` skips the certificate check.
- Like the other VPN endpoints, keep top can manage it as a lazy endpoint.

## When it cannot connect

The user name and password stay in the endpoint (in the profile) and are kept across subscription updates by the app. When the server refuses them (`PPP authentication failed`, which is not retried) or its certificate is not trusted, the endpoint status is failed and its error is the proxy error, so the app can ask the user. An untrusted certificate error ends with `peer-fingerprint AB:CD:...` (SHA-256 of the leaf). The app may offer to trust it by setting `tls.certificate_sha256` to it, which replaces the certificate authority check. Nothing is trusted without the user: an invalid certificate is never accepted by itself.

## Limits

- TCP only underneath; there is no UDP transport.
- The server side (`sstp-server`) is upstream's and is not offered by the app.
