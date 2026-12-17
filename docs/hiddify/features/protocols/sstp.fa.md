# کلاینت SSTP

[English](sstp.en.md) · [همهٔ امکانات هیدیفای](../../index.fa.md)

SSTP (Secure Socket Tunneling Protocol) یک VPN مایکروسافت است که PPP را داخل یک اتصال HTTPS می‌برد.
endpoint با نوع `sstp-client` از sing-box بالادستی می‌آید (کتابخانهٔ `sing-sstp`). هیدیفای آن را با
تگ `with_sstp` داخل هسته می‌گذارد و hiddify-core لینک‌های `sstp://` را وارد می‌کند. این صفحه فقط بخش هیدیفای را می‌گوید.

## چرا استفاده کنیم

- ارائه‌دهنده یا شرکت شما سرور SSTP می‌دهد (Windows RRAS، SoftEther، Mikrotik).
- VPN می‌خواهید که شبیه HTTPS روی پورت ۴۴۳ باشد.

## چطور از فیلترینگ رد می‌شود

تونل داخل TLS و به یک پورت HTTPS عادی می‌رود، پس فیلتر یک اتصال TLS می‌بیند. `sni` می‌تواند نام دیگری
از سرور باشد و گزینه‌های TLS (مثل `tls.utls`) کار می‌کنند. فیلتری که با IP مسدود کند یا دست‌دادن SSTP
داخل TLS را بررسی کند باز هم می‌تواند آن را ببندد.

## چطور کار می‌کند

- نوع endpoint ‏`sstp-client` است با گزینه‌های بالادستی: `server`، `server_port` (۴۴۳)، `username`، `password`،
  `host`، `auth_methods` ‏(`mschapv2`، `mschap`، `pap`، `chap`، `eap-tls`)، `mppe`، `tls` (همیشه روشن) و گزینه‌های dial.
- تگ `with_sstp` در `TAGS` ‏Makefile است.
- لینک `sstp://user:pass@host:port?sni=&insecure=1&auth=mschapv2,mschap&mppe=1&host=#name` در hiddify-core
  (ray2sing) به این endpoint تبدیل می‌شود. اگر پورت نباشد ۴۴۳ است و اگر `sni` نباشد همان host.
- مثل دیگر endpointهای VPN، keep top می‌تواند آن را lazy مدیریت کند.

## محدودیت‌ها

- زیرِ آن فقط TCP است.
- سمت سرور (`sstp-server`) از بالادستی است و اپ آن را نشان نمی‌دهد.
