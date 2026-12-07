# Call tunnel

[فارسی](call.fa.md) · [All Hiddify features](../../index.md)

The call tunnel carries proxy traffic inside a video call on a public conferencing service: VK
Calls, Yandex Telemost, Dion, WB Stream or Bitrix24. One side runs the inbound
`"type": "call"` and the other side runs the outbound `"type": "call"`. Both join the same
call, and the data travels as the call's video frames or WebRTC data channels. It was ported
from sing-box-extended.

**Not tested end to end in Hiddify.** Testing needs accounts on these services, so only the
data-channel code has been checked on its own. Expect to debug it yourself.

## Why use it

- The network allows only a short list of domestic services, and video calls on one of them
  still work.
- Every other proxy is blocked, and you accept low speed and an unstable link to get through.

Choose a normal proxy whenever one works. This tunnel is slower, depends on someone else's
service, and needs a real account on it.

## How it gets past filtering

The client never connects to your server. It connects only to the call service's own web,
signaling and media servers, the same way a browser does when it joins a call. To the filter,
the traffic is a video call to a service that it allows. The data inside the call is encrypted
and, in video mode, packed into frames that start like VP8 video.

Limits:

- **Account bans.** The server side uses your own account. The service can see a call that
  runs all day with a non-human video stream and can block the account.
- **Speed limits.** The service limits the bitrate of video and data channels, so the tunnel is
  much slower than a direct proxy. The speed has not been measured in Hiddify.
- **Service changes.** The code imitates each service's web client: hard-coded API versions,
  a Chrome user agent, and, for Telemost, values scraped from the web page. When a service
  changes its client or API, the tunnel stops working until the code is updated.
- **Captcha on VK.** The VK client side joins as an anonymous guest. VK may ask for a captcha.
  The log then shows "vk-auth: solve the captcha to continue: http://127.0.0.1:PORT/". Open
  that address in a browser on the same device within 5 minutes, or the connection fails.
- **The link is the key.** The encryption key comes from the call link. Anyone who has the
  link, including the service, can read the tunnel and use your server as a proxy. Keep the
  link private.
- It does not help when the service itself is blocked or when the filter limits video calls.

## How it works

- **Server side (inbound).** It logs in to the service with your account and creates a call,
  or joins the call in `join_link`. If it creates the call, it writes the link to the log, for
  example "call[vk]: join_link=…". Connections that arrive through the call go to the router
  like those of any other inbound. The inbound does not listen on a port.
- **Client side (outbound).** It joins the call in `join_link` as a guest, without an account.
  It carries TCP and UDP.
- **Data path.** Each connection is a numbered stream inside one tunnel. The tunnel uses one of
  two carriers:
  - Video: data is encrypted with XChaCha20-Poly1305 and sent as frames of a VP8 video track,
    and on some services also a screen-share track.
  - Data channel: data is sent over the call's WebRTC data channel.
- **Start-up.** Both sides connect when sing-box starts. The server side is connected as soon as
  it has joined the call: it stays in that one call and waits for the client, however long that
  takes. When a try fails (the login, or creating or joining the call), the side logs the error
  and tries again after 5 seconds, then 10 seconds, then 30 seconds, then every minute until
  sing-box stops. Connections to the outbound wait for its first try. While it is not connected,
  they fail with "call: not connected to the call yet". Not every failure is tried again yet:
  see "Known limitations" below.
- **Reconnects.** When the call reconnects, or the client joins late, connections that arrive
  through it go to the router, so route rules keep working.
- **Shutdown.** When the inbound or the outbound is closed, it leaves the call.

## Configuration

Needs the `with_call` build tag. Without it, a config with `"type": "call"` fails with "Call is
not included in this build, rebuild with -tags with_call".

Server (inbound):

```json
{
  "type": "call",
  "tag": "call-in",
  "platform": "vk",
  "join_link": "https://vk.ru/call/join/AbCdEf123",
  "cookies": [
    { "name": "<cookie name>", "value": "<cookie value>" },
    { "name": "<cookie name>", "value": "<cookie value>" }
  ]
}
```

Client (outbound):

```json
{
  "type": "call",
  "tag": "call-out",
  "platform": "vk",
  "join_link": "https://vk.ru/call/join/AbCdEf123"
}
```

The link and the cookies above are placeholders. Use the link of a call you created, and the
cookies of your own logged-in browser session.

| Field | Type | Default | Meaning |
|---|---|---|---|
| `platform` | string | none, required | The service: `vk`, `telemost`, `dion`, `wbstream`, `bitrix`, `soroush` or `bale`. It is not guessed from the link. |
| `join_link` | string | `""` | The call to join. Required on the outbound. On the inbound, leave it empty to create a new call and read its link from the log. |
| `mode` | string | see below | How data is carried, for `wbstream`, `bitrix`, `soroush` and `bale`: `dc` (data channel) or `video`. Both sides must use the same mode. |
| `cookies` | list of `{name, value}` | `[]` | The cookies of your logged-in session on the service. |
| `session` | string | `""` | Session token generated by `sing-box tools call-auth` for `soroush` (`splus1:...`). On `bale` it is optional: joining a link works without it. |
| `email` | string | `""` | Inbound, `dion` only. With `password`, logs in without cookies, or again when the refresh cookie is missing or expired. |
| `password` | string | `""` | Inbound, `dion` only. Goes with `email`. |
| `read_buffer` | number | `32768` | Read buffer size, in bytes, for data-channel tunnels. |

The usual dial fields (`detour`, `bind_interface` and the rest) also work. The tunnel uses them
to reach the call service.

### Platforms

| `platform` | Service | Inbound | `join_link` | `mode` |
|---|---|---|---|---|
| `vk` | VK Calls | yes | A VK call link. The last part of the path is the call token. | not used, video |
| `telemost` | Yandex Telemost | yes | A Telemost conference link. | not used, video |
| `dion` | Dion | yes | `https://dion.vc/event/<slug>`, `dion://<slug>` or the slug alone. | not used, video |
| `wbstream` | WB Stream | yes | `https://stream.wb.ru/room/<id>`, `wbstream://<id>` or the id alone. | `dc` (default) or `video` |
| `bitrix` | Bitrix24 | **no** | `https://<portal>/video/<alias>` | `video` (default) or `dc` |
| `soroush` | Soroush Plus | yes | A Soroush meet link: `https://splus.ir/meet/<slug>`, `soroush://<slug>` or the slug alone. | `dc` (default) or `video` |
| `bale` | Bale | yes | A Bale meet link: `https://meet.bale.ai/i/<code>`, `bale://<code>` or the code alone. | `dc` (default) or `video` |

### Cookies & Session Registration

`cookies` is a JSON list of `{"name": …, "value": …}` objects, the format that browser cookie
export extensions produce. Other fields in those objects are ignored. Entries without a name
are skipped. Copy the cookies of a browser where you are logged in to the service. What each
service needs, as far as the code shows:

- `vk`: your vk.ru login cookies. The code sends them to login.vk.ru to get a token.
- `telemost`: your Yandex login cookies. The code sends them to the Telemost API.
- `dion`: the code reads `vc-refresh-token` and `vc-access-token`. If `vc-refresh-token` is
  missing or rejected and `email` and `password` are set, it logs in with them instead. With
  `email` and `password`, the list can be empty. Without them, it must not be.
- `wbstream`: must include `__wb_device_id`. Of the rest, only `wbx-refresh`, `x_wbaas_token`,
  `_wbauid` and `wbx-validation-key` are sent.
- `soroush`: uses MTProto over WebSocket (`wss://im-server.splus.ir:443/apiws`) and LiveKit. Run
  `sing-box tools call-auth -p soroush` to register/sign in with your phone number and SMS OTP
  code, then put the returned `splus1:...` token in `session` (or the `splus_session` cookie).
- `bale`: Bale Meet calls run over a WebSocket (`wss://meet.bale.ai/ws`) speaking the web app's
  mkproto framing, plus LiveKit. Joining a link needs no account at all: the joiner takes a guest
  token from `https://meet.bale.ai/token` and joins the call. To get a link, create one once in
  the Bale app and put it in `join_link`; a `session` token (`sing-box tools call-auth -p bale`)
  is optional.

The cookies and the password are as powerful as your account login. Anyone who reads your
config can use your account.

### Notes

- `bitrix` works only as an outbound. An inbound with `"platform": "bitrix"` fails with "call:
  unsupported platform bitrix", so a Hiddify server cannot be the other side.
- The outbound accepts `cookies`, but they are not used: the client always joins as a guest.
- `max_buffered_amount` and `memory_limit` are accepted and have no effect.
- On `wbstream`, a `mode` other than `dc` or `video` makes the config fail to load with
  "call: unknown wbstream mode …, use dc or video".
- On `telemost`, when the relay fails to start, the error is logged and sing-box keeps running.
- On `vk`, the log does not show the call's join token, which is part of the tunnel key.
- When the server side creates a new call, the link changes each time it connects. Set
  `join_link` on the inbound to keep it the same.
- On `soroush`, both inbound and outbound require a `session` token obtained via
  phone number + SMS verification (`sing-box tools call-auth -p soroush`). On `bale`, neither side
  needs one: both join the call as guests, and media/data then travels over LiveKit (`dc` or
  `video` mode).

## Known limitations

These gaps are known and not fixed yet. They were found by reading the code. Like the rest of
this feature, they have not been seen on a real call. Each one is marked `TODO(hiddify)` in the
source, at the place named here.

1. **A call session that ends by itself is not started again.** The inbound and the outbound
   connect once and keep what that connect gave them. When the session ends without being
   closed, nothing connects again. The tunnel is down until sing-box restarts, and connections
   through it wait until they time out.
    - Server side, `dion`: there is no rejoin. The session is over when its media connection
      (ICE) or its signaling connection dies (`ConnectCreator` in
      `transport/call/dion/connect.go`).
    - Server side, `vk`: the session joins the call again when its signaling connection drops,
      but it stops for good when the service answers a rejoin without a signaling address. The
      log then shows "[vk-ws] no wt_endpoint in join response" (`Run` in
      `transport/call/vk/creator.go`).
    - Server side, `telemost` and `wbstream`: these join again until the inbound is closed.
    - Client side, every platform: the client joins the call again by itself, but the outbound
      keeps the tunnel of its first session. The tunnel of a later session is dropped, so the
      outbound does not work again after the first reconnect (`ConnectJoiner` in each
      platform's `connect.go`).
    - Later fix: a session reports its end, and the inbound or the outbound connects again with
      the waits of a failed connect (5 seconds, 10 seconds, 30 seconds, then every minute). A
      client's later tunnel replaces its first one.
2. **A client whose first join fails is not tried again.** The client joins the call in the
   background, and only a success is reported. When the first join fails (the room does not
   exist, the guest is refused, the call service cannot be reached), the error is logged once,
   for example "dion-joiner: auth: …", and the connect goes on waiting until the outbound is
   closed. The retries described under "Start-up" do not run for such a failure, and connections
   to the outbound wait until they time out instead of failing with "call: not connected to the
   call yet". On `vk`, the guest login comes before the join and is tried again; the join after
   it is not (`ConnectJoiner` in each platform's `connect.go`). Later fix: the join reports its
   end and its error to the connect.
3. **The VK server side serves data-channel clients itself, past the router.** The `vk` inbound
   also serves a client that sends on the call's "tunnel" data channel instead of video. For
   such a client it opens the destinations itself, with the inbound's dial fields (directly,
   when none is set). Route rules, DNS rules and other outbounds do not apply to that traffic.
   Hiddify's VK client always uses video, so only another program that has the call link reaches
   this path (`handleDCMessage` in `transport/call/vk/relay.go`). Later fix: hand these
   connections to the inbound like the video ones, which needs a VK account to check, or remove
   data-channel mode from the VK server side.

## Sources and credits

Parts of this feature come from these projects. Thanks to their authors.

- [shtorm-7/sing-box-extended](https://github.com/shtorm-7/sing-box-extended): the call tunnel, its inbound and outbound, and the clients for VK, Telemost, Dion, WB Stream and Bitrix24 were ported from it.
- [kulikov0/headless-client](https://github.com/kulikov0/headless-client): makes the service clients send Chrome's TLS, HTTP/2 and DTLS fingerprint.
- [pion](https://github.com/pion): the WebRTC libraries (RTP, data channels, interceptors) that carry the call.
- [xtaci/kcp-go](https://github.com/xtaci/kcp-go): the reliable stream over the video tracks.

Related projects:

- [kulikov0/whitelist-bypass](https://github.com/kulikov0/whitelist-bypass): tunnels through the media servers of VK and Yandex Telemost calls.
- [openlibrecommunity/olcrtc](https://github.com/openlibrecommunity/olcrtc): tunnels through online meeting services.
- [cacggghp/vk-turn-proxy](https://github.com/cacggghp/vk-turn-proxy): carries WireGuard or Hysteria through the TURN servers of VK calls.
- [jaykaiperson/lionheart](https://github.com/jaykaiperson/lionheart): a similar tunnel for WB Stream.

## See also

- [Bond](bond.en.md)
- [All Hiddify features](../../index.md)
