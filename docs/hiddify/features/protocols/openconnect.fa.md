<div dir="rtl">

# OpenConnect (AnyConnect)

[English](openconnect.en.md) · [همهٔ امکانات هیدیفای](../../index.fa.md)

OpenConnect به سرورهای VPN سازمانی وصل می‌شود: Cisco AnyConnect و ocserv، ‏GlobalProtect، ‏Fortinet، ‏F5،
‏Pulse و Juniper Network Connect. ‏endpoint با نوع `openconnect` از sing-box بالادستی می‌آید (کتابخانهٔ
`sing-openconnect`). هیدیفای آن را با تگ `with_openconnect` داخل هسته می‌گذارد، کاری کرده که دلیل وصل نشدن را
بگوید، و hiddify-core لینک‌های `openconnect://` را وارد می‌کند. این صفحه فقط بخش هیدیفای را می‌گوید.

## چرا استفاده کنیم

- شرکت، دانشگاه یا ارائه‌دهندهٔ شما سرور AnyConnect یا ocserv می‌دهد.
- VPN می‌خواهید که با HTTPS روی پورت ۴۴۳ وارد شود.

## چطور از فیلترینگ رد می‌شود

ورود و تونل داخل TLS و روی یک پورت HTTPS عادی است، پس فیلتر یک اتصال TLS می‌بیند. AnyConnect بعد از آن اگر بتواند
بسته‌ها را به DTLS روی UDP می‌برد؛ `no_udp` آن‌ها را در TCP نگه می‌دارد، برای جایی که UDP بسته یا زیر نظر است. فیلتری
که با IP مسدود کند، یا کلاینت TLS یا درخواست‌های این VPNها را بشناسد، باز هم می‌تواند آن را ببندد.

## چطور کار می‌کند

- کلاینتی که `on_demand` نیست تا برقراری تونل «در حال اتصال» است و همان لحظهٔ برقراری آزمایش می‌شود.
- کتابخانه وقتی سرور رمز را رد کند خطا نمی‌دهد: منتظر پاسخ فرم سرور می‌ماند. در این مدت وضعیت endpoint ناموفق است و
  خطایش خطای پروکسی است (پایین را ببینید).

## پیکربندی

</div>

```json
{
  "type": "openconnect",
  "tag": "office",
  "server": "vpn.example.com:443",
  "flavor": "anyconnect",
  "username": "user",
  "password": "password",
  "auth_group": "Staff",
  "tls": { "server_name": "vpn.example.com" }
}
```

<div dir="rtl">

| فیلد | معنی |
|---|---|
| `server` | نشانی، با پورت اگر ۴۴۳ نیست، یا یک نشانی کامل `https://` اگر سرور مسیر لازم دارد |
| `flavor` | `anyconnect` (پیش‌فرض، برای ocserv هم)، `gp`، `fortinet`، `f5`، `pulse` یا `nc` |
| `username`، `password` | حساب |
| `auth_group` | گروه ورود، با نام یا مقدارش، وقتی سرور چند گروه دارد |
| `no_udp` | بسته‌ها در TCP بمانند |
| `tls` | همیشه روشن است؛ `enabled` و `utls` ندارد. `peer_fingerprint` گواهی سرور را ثابت می‌کند |

بقیهٔ فیلدها همان بالادستی است.

لینک در hiddify-core (ray2sing) به این endpoint تبدیل می‌شود:

</div>

```
openconnect://user:pass@host:port/path?flavor=anyconnect&group=Staff&sni=&insecure=1&pin=pin-sha256:...&no_udp=1#name
```

<div dir="rtl">

اگر پورت نباشد ۴۴۳ است و فقط سرور لازم است. `insecure=1` بررسی گواهی را کنار می‌گذارد؛ `pin` فقط به همین گواهی‌ها
اعتماد می‌کند.

## وقتی وصل نمی‌شود

| خطای پروکسی | معنی |
|---|---|
| `authentication failed: ...` | سرور نام کاربری و رمز را رد کرده، یا آن‌ها را می‌خواهد و داده نشده‌اند |
| `authentication failed: dynamic challenge required: ...` | چیز دیگری می‌خواهد: کد یک‌بارمصرف، گروه (انتخاب‌هایش نوشته می‌شود)، مرورگر، گواهی کلاینت |
| `server certificate not trusted: ...; to trust it: peer-fingerprint AB:CD:...` | گواهی مورد اعتماد نیست. اثر انگشت، SHA-256 **کلید عمومی** است، نه خود گواهی |

متن‌ها همان متن‌های کلاینت OpenVPN است. برای اعتماد به گواهی، `tls.peer_fingerprint` را `sha256:` و ۶۴ رقم بدون دونقطه
بگذارید. بدون کاربر به چیزی اعتماد نمی‌شود.

## محدودیت‌ها

- کد یک‌بارمصرفِ برنامه‌ها با `token` ‏(`totp`، `hotp`، `stoken`) کار می‌کند. کدی که سرور می‌فرستد و ورود با مرورگر پاسخی از راه
  API ‏VPN ‏(`CompleteAuthChallenge`) می‌خواهند که اپ هیدیفای هنوز از آن استفاده نمی‌کند.
- سروری که گواهی ثابت‌شده‌اش کلید تازه گرفته با «TLS peer certificate does not match any configured fingerprint»
  ناموفق می‌شود، بدون اثر انگشت تازه.
- سمت سرور ندارد. L2TP پشتیبانی نمی‌شود.

## همچنین ببینید

- [SSTP](sstp.fa.md)

</div>
