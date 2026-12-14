<p align="center"><img src="assets/ctunnel-hero.svg" alt="C-Tunnel" width="960"></p>

<p align="center"><a href="README.md">English</a> · <b>فارسی</b> · <a href="README_RU.md">Русский</a></p>

<p align="center">
  <a href="https://github.com/CIAUB/C-Tunnel/releases/latest"><img src="https://img.shields.io/github/v/release/CIAUB/C-Tunnel?color=b91c1c&label=release" alt="Release"></a>
  <a href="https://github.com/CIAUB/C-Tunnel/actions/workflows/ci.yml"><img src="https://github.com/CIAUB/C-Tunnel/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/Go-1.26.2%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.26.2+">
  <img src="https://img.shields.io/badge/Linux-amd64%20%7C%20arm64%20%7C%20armv7-333?logo=linux&logoColor=white" alt="Linux amd64 | arm64 | armv7">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-525252" alt="AGPL-3.0"></a>
  <a href="https://t.me/CiAUB_CH"><img src="https://img.shields.io/badge/Telegram-@CiAUB__CH-26A5E4?logo=telegram&logoColor=white" alt="Telegram"></a>
</p>

# C-Tunnel

با یک سرور ایران، پورت‌ها را به یک یا چند سرور خارج هدایت کنید. هر اتصال تونل، مسیر و سرویس خودش را دارد. دو سمت را از ترمینال راه بیندازید و اتصال و ترافیک را در پنل وب ببینید.

## نصب سریع

روی **هر دو سرور** اجرا کنید. به لینوکس با systemd و دسترسی root نیاز دارید. پورت یا پروتکل IP روش انتخابی را در فایروال هر دو سمت باز کنید.

```bash
curl -fsSLo install.sh https://raw.githubusercontent.com/CIAUB/C-Tunnel/main/install.sh &&
  sudo bash install.sh &&
  sudo ctunnel
```

نصاب آخرین انتشار پایدار عمومی را می‌گیرد و SHA256SUMS آن را بررسی می‌کند. پس از انتشار عمومی نسخهٔ v2.2.1 می‌توانید آن را با `sudo bash install.sh v2.2.1` نصب کنید. در مرحلهٔ staging، بستهٔ آفلاین v2.2.1 را استخراج و `install.sh` داخل آن را محلی اجرا کنید.

## اتصال دو سرور

۱. در منوی `sudo ctunnel` گزینهٔ **Setup Iran** را انتخاب کنید. روش اتصال، IP سرور مقابل و پورت‌های موردنیاز را وارد کنید.

۲. لینک راه‌اندازی را خصوصی منتقل کنید. روی سرور دوم، **Setup Kharej** را انتخاب کنید و لینک را وارد کنید.

۳. با `sudo ctunnel status` وضعیت سرویس و ترافیک را ببینید. برای آزمایش کل مسیر، از یکی از پورت‌های هدایت‌شده استفاده کنید.

### IPهای جایگزین و تغییر خودکار مسیر

در بخش **Advanced** فرم تونل، IPهای محلی و مقابل را به ترتیب جفت‌ها وارد کنید. علاوه بر جفت اصلی، تا هفت جفت جایگزین پشتیبانی می‌شود. اگر یک سمت IP ثابتی دارد، فهرست آن سمت را خالی بگذارید. آدرس‌ها باید به سرورهای شما اختصاص داشته باشند. در WireGuard و Geneve بومی، لینوکس آدرس مبدأ را از روی جدول مسیریابی انتخاب می‌کند. لینک راه‌اندازی، جفت‌ها و روش پشتیبان را به سمت دوم منتقل می‌کند.

عامل روی هر دو سرور باید فعال باشد. برای سنجش مسیر و هماهنگی احرازهویت‌شده، **UDP 7719** را بین آدرس‌های دو همتا مجاز کنید. اگر کانال هماهنگی و مسیر داده هر دو قطع شوند، هر عامل مسیرها و روش‌های تنظیم‌شده را مستقل امتحان می‌کند. تعویض مسیر، ترنسپورت را دوباره راه‌اندازی می‌کند و اتصال‌های TCP باز باید دوباره برقرار شوند.

## تغییرات ۲.۲.۱

در ساخت دستی تونل، پیش از انتخاب روش یا تشخیص IP، در پاسخ به `Use IPv6? [y/N]` گزینهٔ `y` را وارد کنید. Enter یا `n`، IPv4 را انتخاب می‌کند. لینک راه‌اندازی خانوادهٔ IP ثبت‌شده در لینک را حفظ می‌کند.

۴۷ روش از ۵۲ روش کاتالوگ، از جمله تونل‌های کرنل، TUN، FRP، L4 و XGRE+FRP، از آدرس IPv6 همتا پشتیبانی می‌کنند. CLI، پنل وب و ربات تلگرام از تأیید مشترک همتا استفاده می‌کنند. تونل‌های دادهٔ PCK، FakeTCP و ICMP از IPv4 استفاده می‌کنند. SIT و 6to4-GRE بومی به IPv4 بیرونی نیاز دارند. حالت مستقیم خام 6to4 نیز به IPv4 بیرونی نیاز دارد. برای 6to4 با همتای IPv6، حامل TCP معکوس یا حامل TCP مستقیم با پروفایل TURBO/HYPER را انتخاب کنید.

اگر سرویس UDP پشت تونل بدون رابط فقط روی `[::1]` گوش می‌دهد، در بخش `[Service]` از فایل تنظیمات تکمیلی systemd برای نمونهٔ `ctunnel-engine@NAME.service` در سمت خارج، `Environment=L4_UDP_BACKEND_IPV6=true` را بگذارید. تنظیمات systemd را بازخوانی و آن نمونه را دوباره راه‌اندازی کنید. مقصد پیش‌فرض UDP، loopback در IPv4 است.

ابتدا مقصد را برای پذیرش PROXY protocol v2 تنظیم کنید. برای فوروارد عمومی TCP در تونل بدون اینترفیس، **Send Real Client IP** را در هر دو سمت روشن کنید تا آدرس IPv4 یا IPv6 و پورت کاربر منتقل شود. با دو موتور v2.2.1، تغییر تنها این گزینه به‌صورت زنده اعمال می‌شود و رفتار اتصال‌های TCP باز حفظ می‌شود. اگر فقط سمت خارج روشن باشد، مقصد سرآیند LOCAL بدون آدرس کاربر می‌گیرد. اگر سمت خارج خاموش باشد، مقصد مستقیماً جریان برنامه را می‌گیرد. در صورت استفاده از یک همتای v2.2.0، تنظیم دو سمت باید یکسان باشد.

پنل وب منتظر همان تأیید همتا می‌ماند که CLI و ربات تلگرام استفاده می‌کنند. این رفتار در XGRE+FRP چندخطی هم برقرار است.

[CHANGELOG.md](CHANGELOG.md#221)

## تغییرات ۲.۲.۰

- **QUIC DATAGRAM** جریان‌های TCP و دیتاگرام‌های UDP را با TLS 1.3 و کلید تثبیت‌شده حمل می‌کند. Reno یا BBR را انتخاب کنید و آزمایش را پس از اتصال دو سر تونل انجام دهید.
- برای **جبران افت بسته**، روش‌های سازگار FEC تطبیقی دارند. زمان‌بندی تأیید دریافت در KCP نیز با بار ترافیک تغییر می‌کند.
- **Connection Test** نتیجهٔ ارسال و دریافت را جدا نشان می‌دهد. پنل وضعیت سرویس محلی و تأیید اتصال به همتا را جداگانه نمایش می‌دهد.

[CHANGELOG.md](CHANGELOG.md#220)

### رمزنگاری جریان

گزینهٔ **Stream encryption** را در هر دو سمت فعال کنید. TCP و نسخهٔ mux آن از TLS 1.3 با کلید تثبیت‌شده استفاده می‌کنند. WS/WSS محافظت‌شده بعد از HTTP Upgrade از X25519 و ChaCha20-Poly1305 استفاده می‌کند و WSS لایهٔ TLS بیرونی را هم نگه می‌دارد. ابتدا سمت شنونده را بسازید (ایران در حالت معکوس، خارج در حالت مستقیم). لینک آن حاوی توکن تونل است و باید در سمت آغازگر اتصال وارد شود.

هر دو سمت WS/WSS محافظت‌شده را هم‌زمان به ۲.۲.۰ ارتقا دهید. هنگام انتقال شنونده، پیش از وارد کردن پشتیبان JSON، فایل خصوصی `/etc/ctunnel/transport-identity.pem` را با دسترسی محدود به مالک بازیابی کنید.

### پراکسی داخلی

روی سرور خارج از **Manage → Built-in Proxy**، پراکسی SOCKS5 برای TCP/UDP یا HTTP/CONNECT را انتخاب کنید. پراکسی جدید روی loopback گوش می‌دهد. برای هدایت پورت در TUN، **Loopback and tunnel IPs** را انتخاب کنید. پیش از باز کردن پورت پراکسی به کاربران دیگر، نام کاربری و گذرواژه بگذارید. برای UDP در SOCKS5، در هر دو سمت TCP و UDP را روی همان شماره پورت هدایت کنید.

## پنل وب

در منوی `sudo ctunnel`، **Web Panel → Start** را بزنید. با نشانی و کدی که منو نمایش می‌دهد وارد شوید. پنل ابتدا با HTTP فعال می‌شود. برای ورود از شبکهٔ عمومی، ابتدا HTTPS را تنظیم کنید یا از یک اتصال مورداعتماد استفاده کنید.

### نمای کلی

![نمای کلی مصرف منابع سرور و ترافیک](assets/panel-overview.png)

### تونل‌ها

![وضعیت هر تونل و ابزارهای مدیریت آن](assets/panel-tunnels.png)

## نصب آفلاین

روی دستگاهی با اینترنت، بستهٔ معماری سرور را بگیرید و به سرور منتقل کنید. دستورها را در پوشه‌ای تازه که فقط فایل ZIP در آن است اجرا کنید. مثال برای amd64 است؛ برای ARM نام فایل را تغییر دهید.

[amd64](https://github.com/CIAUB/C-Tunnel/releases/latest/download/ctunnel-offline-amd64.zip) · [arm64](https://github.com/CIAUB/C-Tunnel/releases/latest/download/ctunnel-offline-arm64.zip) · [armv7](https://github.com/CIAUB/C-Tunnel/releases/latest/download/ctunnel-offline-armv7.zip)

```bash
unzip -q ctunnel-offline-amd64.zip &&
  sudo bash ctunnel-offline/install.sh
```

نصاب داخل بسته SHA256SUMS را محلی بررسی می‌کند. اگر unzip ندارید، بستهٔ tar.gz همان معماری را با tar باز کنید. ابزارهای سیستمی موردنیاز را پیش از قطع اینترنت نصب کنید.

## مرجع مدیریت سرور

<details>
<summary>پیش‌نیازها</summary>

- لینوکس با systemd: Ubuntu 20.04 به بالا، Debian 11 به بالا یا مشابه
- معماری `amd64`، `arm64` یا `armv7` (ARM ۳۲ بیتی)
- دسترسی root
- IP عمومی روی هر سرور، و باز بودن پروتکل یا پورت UDP تانل در دیتاسنتر

اگر `iproute2`، `iptables` و `curl` نصب نباشند، `install.sh` خودش نصبشان می‌کند. برای WireGuard بسته‌ی `wireguard-tools` هم لازم است.

</details>

<details>
<summary>انتخاب روش</summary>

| وضعیت | پیشنهاد |
|---|---|
| GRE و IPIP فیلتر نیستند | `gre`، `6to4`، `ipip`: سرعت کرنل، کمترین مصرف CPU |
| پروتکل‌های خام IP فیلترند | `dtls-1.3`، `quic-v1`، `wireguard`، یا `gre` با پورت FOU |
| مسیر packet loss دارد یا ناپایدار است | `rudp-fec`، یا `udpmux` برای فوروارد پورت |
| GRE و IPIP فیلترند، UDP ساده رد می‌شود و رمزنگاری لازم نیست | `bareudp` |
| تماس تصویری رد می‌شود ولی بقیه‌ی UDP محدود است | `stun-turn` |
| ترافیک VPN از نوع IPsec رد می‌شود | `esp-udp` |
| پورت UDP 2152 (هسته‌ی شبکه‌ی موبایل) کاری ندارد | `gtp-u` |
| UDP بسته است ولی TCP باز است | `faketcp` |
| فقط ping رد می‌شود | `icmp` |
| رمزنگاری با سرعت کرنل | `xfrm-ipsec`، `wireguard` |
| طرف مقابل میکروتیک است | `gre`، `ipip`، `eoip`، `vxlan`، `wireguard` |

مطمئن نیستید؟ اول روی سرور ایران **0) Connection Test** را بزنید (یک لینک `ctunnel-test://` می‌دهد)، بعد روی سرور خارج لینک را بچسبانید. یک جدول زنده نشان می‌دهد کدام روش در حال تست است. کنار هر روش `ok`، `unstable` یا `blocked` نوشته می‌شود، سرعت هر روشِ سالم، MTU مسیر و سرعت TCP اندازه گرفته می‌شود و بهترین روش با MTU مناسبش پیشنهاد می‌شود:

```text
RESULT  FAMILY     METHOD        STATUS    ECHOES  PROGRESS

🟢      L3-Direct  6to4          OK        10/10   ▰▰▰▰▰▰▰▰ 100%
🟢      UDP-Crypt  dtls-1.3      OK        10/10   ▰▰▰▰▰▰▰▰ 100%
🟡      UDP-Crypt  quic-v1       UNSTABLE  7/10    ▰▰▰▰▰▰▱▱  70%
🔴      L3-Direct  gre           BLOCKED   0/10    ▱▱▱▱▱▱▱▱   0%

Works steadily:

   METHOD        FAMILY     LATENCY          DOWNLOAD     UPLOAD       TOTAL
🟢 6to4          L3-Direct  42.1 ms ±0.8     1.12 Gbps    418.6 Mbps   1.54 Gbps
🟢 dtls-1.3      UDP-Crypt  42.3 ms ±0.9     1.05 Gbps    402.3 Mbps   1.45 Gbps

BEST SETTINGS
Method           6to4           42.1 ms ±0.8, 0% loss
Download         1.12 Gbps      6to4 packets at full rate for 1 s
Upload           418.6 Mbps     6to4 packets at full rate for 1 s
Path MTU         1500           full-size packets pass
Tunnel MTU       1440           path MTU minus 6to4 overhead
TCP download     1.18 Gbps      4 TCP streams, bytes confirmed by the receiver
TCP upload       431.0 Mbps     4 TCP streams, bytes confirmed by the receiver
```

در زمان تست، روی سرور ایران پورت UDP 7712، پورت TCP 7711 و پروتکل‌های IP شماره‌ی 4، 41، 47، 50، 97 و 115 باید باز باشند.

### حالت ریورس

در حالت REVERSE سرور خارج به ایران وصل می‌شود و سرور ایران فقط گوش می‌دهد؛ یعنی ایران هیچ‌وقت به IP خارجی کانکشن نمی‌زند.

| لایه | مسیر | مناسب برای |
|---|---|---|
| UDP-Crypt (`rev+dtls-1.3`، `rev+quic-v1`…) | خارج UDP به ایران می‌فرستد، همان بسته‌های DIRECT | لینک‌های پرلاس یا پینگ بالا |
| WireGuard (`rev+wireguard`) | خارج کلاینت وایرگارد است | میکروتیک و کلاینت‌های معمولی |
| کرنل L3/L2 (`frp+gre`، `frp+vxlan`…) | استریم‌های TCP موازی با رمزنگاری اختیاری جریان با TLS | لینک تمیز که فقط TCP رد می‌شود |
| لایه ۴ (`tcp`، `tcpmux`، `pck`، `ws`، `wsmux`، `wss`، `wssmux`، `udp`، `udpmux`) | فوروارد پورت لایه ۴: هر کانکشن کاربر یا جریان UDP استریم خودش را دارد، بدون IP تانل | سرویس‌های TCP (VLESS، Trojan…) بدون TCP-in-TCP، لینک‌هایی که فقط WebSocket یا TLS رد می‌کنند، و لینک‌های پرلاس (`udp`، `udpmux`) |
| گیمینگ اختصاصی (`game-udp`، `game-fec`، `game-dup`، `game-kcp`) | UDP فوق‌سبک با DSCP EF، بازیابی 0-RTT XOR-FEC، ارسال دوگانه‌ی بسته‌های کوچک یا KCP لایه ۴ با تیک ۵ms | بازی آنلاین رقابتی (کمترین پینگ در برابر مقاومت در مقابل پکت‌لاس، در هر دو حالت Direct و Reverse) |

هر کانکشن داخلی روی یک استریم TCP می‌ماند تا جابه‌جا نرسد و هر استریم صف خودش را دارد. در تست ما سرعت حامل TCP نسبت به 0.1.5 حدوداً دو برابر شد (از حدود ۳۹۰ به ۶۹۰ مگابیت روی لینک ۸۰۰ مگابیتی). تست اتصال همه‌ی گزینه‌های ریورس را هم می‌سنجد: برای هر روش UDP یک ردیف `rev+`، و برای هر گزینه‌ی پشتیبانی‌شده به سبک FRP یک ردیف مستقل `frp+METHOD` با استریم‌های TCP تازه، payload مخصوص همان روش، echo تأییدشده و سرعت جدا. این‌ها تست شکل حامل و کپسوله‌سازی هستند، نه تست یکپارچگی تانل کرنل. Best Settings سریع‌ترین گزینه‌ی ریورس را نام می‌برد.

### روش‌های Stealth

چهار تانل لایه ۳ با رمزنگاری AES-256-GCM (کلید جدا برای هر جهت، padding تصادفی) که بسته‌هایشان به شکل UDP ساده نمی‌روند. در حالت DIRECT (اول ایران وصل می‌شود) و REVERSE (اول خارج وصل می‌شود) کار می‌کنند.

| روش | بین دو سرور | کی استفاده شود |
|---|---|---|
| `faketcp` | رکوردهای TLS داخل سگمنت‌های TCP دست‌ساز که با packet socket خوانده می‌شوند (حامل `pck`). برای میان‌افزارها یک کانکشن TCP با sequenceهای سازگار است، ولی داخلش هیچ retransmit نیست؛ پس TCP-in-TCP نداریم و تانل با سرعت UDP کار می‌کند | UDP بسته یا محدود است و TCP نه |
| `icmp` | ICMP echo: درخواست در یک جهت، پاسخ در جهت دیگر، با شناسه‌ای که از secret ساخته می‌شود. کرنل سرورِ پاسخ‌دهنده خودش هم به هر درخواست جواب می‌دهد؛ یک قانون iptables آن جواب‌ها را دور می‌ریزد و جواب‌های تانل را نگه می‌دارد | فقط ping رد می‌شود |
| `stealth-tcp` | حامل TCP چنداستریمی با AES-256-GCM، پین‌کردن جریان بر اساس 5-tuple و pacing از نوع BBR. قالب پیش‌فرض از سرآیندهای شبیه رکورد TLS استفاده می‌کند. گزینهٔ Stream encryption از TLS 1.3 استفاده می‌کند | TCP رد می‌شود و یک تانل TUN لایه ۳ رمزشده و چنداستریمی تمیز می‌خواهید |
| `stealth-ws` | حامل WebSocket چنداستریمی با AES-256-GCM و مسیر URL مخفی SHA-256 (پاسخ `404` به پروب‌های غیرمجاز) و `Host` / SNI سفارشی اختیاری | HTTP/WebSocket در مسیر قابل استفاده است |

`faketcp` و `icmp` مثل `pck` به root و iptables نیاز دارند. `icmp` پورت ندارد. تست اتصال برای `icmp` سرور ایران را با echo requestهای هم‌اندازه‌ی بسته‌های تانل ping می‌کند و برای `faketcp` نتیجه‌ی حامل `pck` را نشان می‌دهد، چون روی همان سوار است.

### روش‌های شبیه‌سازی جدید و BareUDP

`stun-turn`، `gtp-u` و `esp-udp` روش‌های UDP-Crypt هستند: همان رمزنگاری و padding، با هدر TURN ChannelData (رله‌ی تماس‌های WebRTC)، GTP-U G-PDU (ترافیک کاربر در هسته‌ی شبکه‌ی موبایل) یا ESP داخل UDP (VPNهای IPsec پشت NAT). اولین تانل هر کدام، اگر پورت واقعی پروتکل (3478، 2152 یا 4500) آزاد باشد، همان را می‌گیرد؛ تانل‌های بعدی از بازه‌ی معمول پورت می‌گیرند. مثل بقیه‌ی UDP-Crypt فقط هدر شبیه پروتکل است؛ فیلتری که کل رد و بدل را دنبال کند می‌تواند تشخیصشان دهد.

`bareudp` تانل کرنلی است که بسته‌های IPv4 را مستقیم و بدون هدر و رمزنگاری داخل UDP می‌گذارد؛ برای لینک‌هایی که GRE و IPIP فیلترند و UDP ساده رد می‌شود. به Linux 5.7 یا بالاتر با ماژول `bareudp` نیاز دارد و اگر پورت 6635 آزاد باشد همان را می‌گیرد. دستگاه bareudp از هر آدرسی UDP قبول می‌کند، برای همین یک قانون iptables فقط به سرور مقابل اجازه‌ی رسیدن به پورتش را می‌دهد.

### تانل‌های لایه ۴ ریورس

موتور Reverse-L4 روی سرور ایران روی پورت تانل و روی همه‌ی پورت‌های فورواردشده (TCP و UDP) گوش می‌دهد. سرور خارج به پورت تانل وصل می‌شود و هر کانکشن کاربر را به پورت مقصد روی `127.0.0.1` خودش می‌رساند. اینترفیس و IP تانل ندارند، برای همین بنچمارک تانل برایشان کاربرد ندارد. failover دارند، به یک روش لایه ۴ دیگر: تانل تا وقتی بالاست که سرور خارج یک کانکشن به سرور ایران داشته باشد. تست اتصال برای هر روش یک تانل واقعی روی پورت تست لایه ۴ سرور ایران بالا می‌آورد (از منوی ترمینال TCP و UDP 7714، یا اگر اشغال باشد اولین پورت آزاد بعدی؛ منو پورت‌هایی را که باید باز شوند چاپ می‌کند) و سرعت را از داخل آن می‌سنجد.

| روش | بین دو سرور |
|---|---|
| `tcp` | یک کانکشن TCP برای هر کانکشن کاربر، از استخری ۱۶تایی که سرور خارج باز نگه می‌دارد |
| `tcpmux` | استریم‌های smux روی ۴ کانکشن TCP |
| `pck` | استریم‌های smux روی KCP داخل سگمنت‌های TCP دست‌ساز با packet socket (هیچ‌کدام از دو طرف state کرنلی TCP ندارند)؛ رمزشده با AES |
| `ws` | مثل `tcp`، هر کانکشن یک WebSocket |
| `wsmux` | مثل `tcpmux`، روی WebSocket |
| `wss` | مثل `ws`، داخل TLS |
| `wssmux` | مثل `wsmux`، داخل TLS |
| `udp` | یک session از KCP روی UDP برای هر کانکشن کاربر، از استخری ۱۶تایی؛ رمزشده با AES. KCP بسته‌ی گم‌شده را خودش دوباره می‌فرستد، پس لینک پرلاس کمتر از TCP هزینه دارد |
| `udpmux` | استریم‌های smux روی ۲ session از KCP روی UDP؛ رمزشده با AES |
| `quic-datagram` | جریان TCP و دیتاگرام غیرقابل‌اعتماد UDP روی TLS 1.3 با پین هویت و FEC تطبیقی اختیاری |

هر دو سرور در شروع هر اتصال ثابت می‌کنند که توکن تانل را دارند. با خاموش بودن رمزنگاری جریان، `tcp`، `tcpmux`، `ws` و `wsmux` دادهٔ کاربر را بدون رمز می‌فرستند. `udp` و `udpmux` روی سرور ایران به پورت UDP باز نیاز دارند. Host / SNI در روش‌های WebSocket اختیاری است.

#### رمزنگاری انتها‌به‌انتهای جریان

برای TCP، WS، WSS، حالت‌های mux یا حامل TCP/WS در TUN، گزینهٔ **Stream encryption** را در پنل یا CLI فعال کنید. این گزینه به‌طور پیش‌فرض خاموش است. آن را در هر دو سمت فعال کنید. در صورت امکان از شنونده (ایران در حالت معکوس، خارج در حالت مستقیم) شروع کنید و لینک را در اتصال‌گیرنده وارد کنید. اگر ابتدا اتصال‌گیرنده را بسازید، تا دریافت لینک برگشتی شنونده منتظر می‌ماند. لینک حاوی توکن تانل و اثر انگشت عمومی شنونده است. آن را از مسیر مورد اعتماد منتقل کنید.

کلید خصوصی شنونده در `/etc/ctunnel/transport-identity.pem` ذخیره می‌شود. برای حفظ اثر انگشت هنگام جابه‌جایی شنونده، از فایل نسخهٔ پشتیبان خصوصی بگیرید. پس از تغییر کلید، لینک تازهٔ شنونده را در سمت اتصال‌گیرنده وارد کنید.

TCP محافظت‌شده از TLS 1.3 استفاده می‌کند و می‌تواند تعداد محدودی از نوشتن‌های ابتدایی را به قطعات کوچک‌تر تقسیم کند. گزینهٔ **Early TCP chunk variation** با همان فیلد قبلی `stream_padding` اندازهٔ قطعات را تغییر می‌دهد، بدون اینکه بایتی برای padding اضافه کند. مقدار `0` قطعه‌بندی را خاموش می‌کند. پروتکل TLS و قالب فریم‌های محافظت‌شده با بیلدهای قبلیِ دارای TLS سازگار می‌مانند.

WS و WSS محافظت‌شده ابتدا Upgrade معمول HTTP را انجام می‌دهند و سپس سهم عمومی موقت X25519 را ردوبدل می‌کنند. شنوندهٔ C-Tunnel پیش از اثبات توکن از سوی اتصال‌گیرنده، هویت پین‌شدهٔ خود را اثبات می‌کند. رکوردهای داده با ChaCha20-Poly1305 محافظت می‌شوند. **Encrypted padding** در صورت فعال‌بودن، تا سقف تعیین‌شده بایت padding درون فریم‌ها قرار می‌دهد. برای WS/WSS محافظت‌شده هر دو سمت را به `v2.2.0` ارتقا دهید. با خاموش‌بودن رمزنگاری جریان، اتصال از قالب قبلی استفاده می‌کند.

برای WSS پشت پراکسی معکوس، نام DNS و در صورت نیاز پورت پراکسی را در **WSS reverse proxy** وارد کنید. پورت پیش‌فرض `443` است. پراکسی باید WSS را با گواهی معتبر ارائه کند و Upgrade مسیر `/stream` را با WS به شنونده بفرستد. حتی اگر TLS بیرونی در پراکسی پایان یابد، حفاظت WebSocket هویت شنوندهٔ C-Tunnel را با اثر انگشت عمومی او تأیید می‌کند. WSS مستقیم گواهی TLS شنونده را هم با همان اثر انگشت می‌سنجد.

پیش‌فرض **Optional handshake jitter** برابر `0` میلی‌ثانیه است و فعال‌کردن آن می‌تواند تأخیر ایجاد کند. زمان‌بندی بسته‌ها، حجم ترافیک و فرادادهٔ پروتکل بیرونی همچنان قابل مشاهده‌اند.

بین دو network namespace روی ۲ هسته‌ی CPU (iperf3، یک جریان TCP از داخل یک پورت فورواردشده): `tcp` حدود 12.7 Gbps، `ws` 10.8، `tcpmux` 7.6، `wsmux` 6.9، `wss` 6.6، `wssmux` 4.4 و `pck` 0.8 Gbps.

در آزمون نسخهٔ پیشین روی یک مسیر طولانی شبیه‌سازی‌شده (500 Mbit/s، رفت‌وبرگشت 100 ms، loss 0.3٪ در هر جهت؛ iperf3، یک جریان): `tcp`، `ws` و `wss` حدود 425 Mbit/s، `tcpmux` 373، `wsmux` 397، `wssmux` 359، `pck` 185، `udp` 188 و `udpmux` 188 (حدود 300 با چهار جریان). در همان آزمون، `udp`، `udpmux` و `pck` بین دو namespace ۱.۶ تا ۲.۵ برابر، در ۵۰ms حدود ۲۵٪ و در ۱۵۰ms حدود ۱۰ تا ۲۰٪ سریع‌ترند. روش‌های لایه ۳ روی همین مسیر، آپلود: `faketcp` 370، `icmp` 377، `stun-turn` 323، `gtp-u` 311 و `esp-udp` 307 Mbit/s، در برابر 317 برای `quic-v1`.

#### QUIC DATAGRAM

**QUIC** را در CLI یا پنل انتخاب کنید، لینک راه‌اندازی شنونده را وارد کنید و UDP را روی پورت شبکهٔ تانل باز بگذارید. فوروارد TCP از جریان QUIC استفاده می‌کند و فوروارد UDP مرز دیتاگرام را حفظ می‌کند. بررسی MTU حد مناسب مسیر را گزارش می‌دهد. بستهٔ بزرگ‌تر از بودجهٔ دیتاگرام حذف می‌شود. تنظیم FEC تطبیقی و تنظیم قالب روی هر دو سمت باید همسان باشد. QUIC DATAGRAM را با تانل پیکربندی‌شده آزمایش کنید تا پین شنونده در دسترس باشد.

</details>

<details>
<summary>همه‌ی روش‌ها</summary>

<details>
<summary><b>L3 کرنلی</b>: ۱۶ روش</summary>

| روش | توضیح |
|---|---|
| `gre` | GRE (پروتکل 47)، با FOU و lane موازی اختیاری |
| `ipip` | IPv4 داخل IPv4 (پروتکل 4)، با FOU اختیاری |
| `6to4` | حامل SIT با IPIP6 داخلش |
| `6to4-gre` | حامل SIT با IP6GRE داخلش |
| `sit` | IPv6 داخل IPv4؛ فقط IPv6 حمل می‌کند |
| `ip6gre` | GRE روی بستر IPv6 |
| `ipip6` | IPv4 روی بستر IPv6 |
| `ip6ip6` | IPv6 روی IPv6؛ فقط IPv6 حمل می‌کند |
| `wireguard` | WireGuard کرنلی؛ کلیدها از لینک راه‌اندازی ساخته می‌شوند |
| `xfrm-ipsec` | GRE رمزشده با IPsec ESP کرنل (AES-GCM-256) |
| `fou-gre` | GRE داخل UDP |
| `gue-ipip` | IPIP داخل GUE/UDP |
| `ecmp-lanes` | ۲ تا ۸ تانل GRE موازی با کلید و ECMP |
| `bareudp` | IPv4 مستقیم داخل UDP (6635)، بدون هدر؛ Linux 5.7 به بالا |
| `xgre` | GRE چندمسیره‌ی پیشرفته با کلید (`ignore-df`، آماده‌ی FOU، میکروتیک) |
| `xgre-ip` | IPIP داخل حامل چندمسیره‌ی `xGRE` با کلید |

</details>

<details>
<summary><b>L2</b>: ۷ روش</summary>

| روش | توضیح |
|---|---|
| `eoip` | EoIP میکروتیک روی GRE خام، سازگار با RouterOS |
| `gretap` | اترنت روی GRE |
| `ip6gretap` | اترنت روی GRE با IPv6 |
| `vxlan` | اترنت روی UDP (4789) |
| `geneve` | اترنت روی UDP (6081) |
| `l2tpv3` | pseudowire ثابت L2TPv3 روی IP یا UDP |
| `etherip` | EtherIP طبق RFC 3378 (پروتکل 97) |

</details>

<details>
<summary><b>UDP-Crypt</b>: ۱۱ روش با AES-256-GCM</summary>

| روش | بسته‌ها شبیه به |
|---|---|
| `dtls-1.3` | رکوردهای application data در DTLS |
| `quic-v1` | بسته‌های short-header پروتکل QUIC |
| `srtp-direct` | مدیای RTP / SRTP |
| `wg-stealth` | هدر تصادفی وابسته به کلید، با چند بسته‌ی بی‌معنی در شروع |
| `rudp-fec` | دیتاگرام‌های گروهی با parity از نوع XOR (۲+۱) |
| `dnscrypt-udp` | پاسخ‌های DNS |
| `ntp-direct` | بسته‌های سرور NTPv4 |
| `openvpn-dco` | بسته‌های `P_DATA_V2` در OpenVPN |
| `stun-turn` | TURN ChannelData، مثل رله‌ی تماس‌های WebRTC (3478) |
| `gtp-u` | GTP-U G-PDU، ترافیک کاربر در هسته‌ی موبایل (2152) |
| `esp-udp` | ESP داخل UDP، همان‌طور که NAT-T می‌فرستد (4500) |

</details>

<details>
<summary><b>Stealth</b>: ۴ روش با AES-256-GCM</summary>

| روش | بسته‌ها به شکل |
|---|---|
| `faketcp` | رکوردهای TLS در سگمنت‌های TCP دست‌ساز (بدون state و retransmit) |
| `icmp` | درخواست و پاسخ ICMP echo |
| `stealth-tcp` | TCP رمزشدهٔ چنداستریمی روی TUN با TLS 1.3 اختیاری |
| `stealth-ws` | WebSocket رمزشده‌ی چنداستریمی با مسیر مخفی و Host/SNI اختیاری |

</details>

<details>
<summary><b>لایه ۴ (Direct و Reverse)</b>: ۱۰ روش، فوروارد پورت</summary>

| روش | توضیح |
|---|---|
| `tcp` | TCP، یک کانکشن از استخر برای هر کانکشن کاربر (`splice` کرنل) |
| `tcpmux` | TCP + MUX (استریم‌های `smux` v2 روی کانکشن‌های TCP موازی) |
| `pck` | TCP + PCK: KCP در سگمنت‌های TCP دست‌ساز، raw socket، AES |
| `ws` | WebSocket |
| `wsmux` | WebSocket + MUX |
| `wss` | WebSocket داخل TLS |
| `wssmux` | WebSocket داخل TLS + MUX |
| `udp` | UDP: یک session از KCP برای هر کانکشن کاربر، AES |
| `udpmux` | UDP + MUX: استریم‌ها روی sessionهای موازی KCP، AES |
| `quic-datagram` | QUIC با TLS 1.3 و پین هویت، فوروارد جریان و دیتاگرام و Reno یا BBR |

</details>

<details>
<summary><b>گیمینگ اختصاصی (Direct و Reverse)</b>: ۵ روش</summary>

| روش | مناسب برای |
|---|---|
| `game-udp` | کمترین پینگ و جیتر ممکن (`DSCP EF`، `SO_PRIORITY 6`، بدون head-of-line blocking) |
| `game-fec` | بازیابی 0-RTT بسته‌های گم‌شده با XOR-FEC بدون تأخیر ارسال مجدد |
| `game-dup` | ارسال دوگانه‌ی بسته‌های کوچک و حساس به تأخیر بازی (`&lt;= 320 B`) |
| `game-kcp` | فوروارد پورت لایه ۴ با KCP تنظیم‌شده‌ی nodelay و تیک `5 ms` برای مسیرهای ناپایدار |
| `game-dtls` | UDP ضد DPI به شکل DTLS 1.3 با AES-256-GCM و QoS گیمینگ (تانل‌های `dtls-1.3` خودکار به آن منتقل می‌شوند) |

</details>

</details>

<details>
<summary>دستورها</summary>

| دستور | کار |
|---|---|
| `ctunnel` | منوی تعاملی |
| `ctunnel status` | لیست تانل‌ها با وضعیت و ترافیک |
| `ctunnel up\|restart\|down NAME` | کنترل یک تانل |
| `ctunnel set-peer NAME NEW_IP` | تغییر درجای IP سرور مقابل (`-all OLD NEW` همه‌ی تانل‌های منطبق را عوض می‌کند) |
| `ctunnel set-profile NAME auto\|eco\|turbo\|hyper` | تغییر پروفایل کارایی و ری‌استارت |
| `ctunnel link NAME` | لینک راه‌اندازی، دستور نصب یک‌خطی و دستورهای میکروتیک برای طرف مقابل |
| `ctunnel apply-link 'ctunnel://…'` | ساختن و روشن کردن تانل از روی لینک |
| `ctunnel conntest-server` | سمت ایران تست اتصال؛ لینک تست را چاپ می‌کند |
| `ctunnel conntest 'ctunnel-test://…'` | سمت خارج: کدام روش‌ها رد می‌شوند، سرعت و پیشنهاد |
| `ctunnel conntest -new 'ctunnel-test://…'` | فقط روش‌های جدید نسخه‌ی ۲.۰؛ با `-only udp,udpmux` هر فهرست دلخواه |
| `ctunnel linktest HOST` | پینگ، loss و سرعت تا HOST، مثلاً IP تانل |
| `ctunnel speedtest-server` | پاسخ‌دهنده برای `linktest` (TCP 7711) |
| `ctunnel optimize` | BBR + fq، بافر سوکت ۶۴ مگابایتی و IP forwarding |
| `ctunnel restart-all` | ری‌استارت همه‌ی تانل‌ها (Manage → Auto Refresh این را با cron اجرا می‌کند) |
| `ctunnel proxy-serve` | پروکسی داخلی SOCKS5/HTTP (Manage → Built-in Proxy راهش می‌اندازد) |
| `ctunnel agent` | Failover و پاسخ‌دهنده‌ی بنچمارک تانل (`ctunnel-agent.service` اجرایش می‌کند) |
| `ctunnel panel` | اجرای پنل وب در پیش‌زمینه |
| `ctunnel catalog` | لیست همه‌ی روش‌ها |
| `ctunnel --version` | نمایش نسخه |

</details>

<details>
<summary>فایل‌ها و سرویس‌ها</summary>

| مسیر | کاربرد |
|---|---|
| `/etc/ctunnel/state.json` | تانل‌ها، پورت پنل و کد ورود |
| `/etc/ctunnel/panel.json` | مسیر پنل، دامنه و مسیر گواهی‌های ذخیره‌شده |
| `/etc/ctunnel/proxy.json` | تنظیمات و اعتبارنامهٔ پروکسی داخلی |
| `/etc/ctunnel/transport-identity.pem` | هویت پایدار شنونده برای ترنسپورت‌های محافظت‌شده |
| `/etc/ctunnel/tunnels/NAME.env` | تنظیمات یک تانل |
| `/usr/local/lib/ctunnel/ctunnel-kernel` | ساخت اینترفیس‌ها، فوروارد پورت و IPsec |
| `ctunnel@NAME.service` | تانل‌های کرنلی |
| `ctunnel-engine@NAME.service` | UDP-Crypt، EoIP و EtherIP |
| `ctunnel-panel.service` | پنل وب |
| `ctunnel-proxy.service` | پروکسی داخلی SOCKS5 و HTTP |
| `ctunnel-agent.service` | Failover و پاسخ‌دهنده‌ی بنچمارک تانل (TCP 7719 روی IPهای تانل) |
| `/etc/ctunnel/failover/NAME` | مسیر جایگزین یا روش پشتیبان انتخاب‌شده |
| `/etc/ctunnel/telegram.json` | تنظیمات هشدار تلگرام (توکن بات، Chat ID، هشدارها) |
| `/var/log/ctunnel-update.log` | لاگ آخرین آپدیتی که از پنل شروع شده |

لاگ:

```bash
journalctl -u ctunnel@t1 -u ctunnel-engine@t1 -n 50
```

</details>

<details>
<summary>عیب‌یابی</summary>

| مشکل | علت و راه‌حل |
|---|---|
| وضعیت `failed` | لاگ بالا را ببینید. معمولاً یک ماژول کرنل نیست (`modprobe ip_gre`) یا دیتاسنتر پروتکل را بسته است. |
| وضعیت `up` است ولی ترافیک رد نمی‌شود | طرف مقابل تنظیم نشده یا فایروال جلوی تانل را گرفته. برای UDP-Crypt و WireGuard پورت UDP و برای GRE پروتکل 47 را باز کنید. |
| UDP-Crypt بعد از ری‌استارت بسته‌ها را دور می‌ریزد | ساعت دو سرور باید تقریباً درست باشد (NTP)، چون شماره‌ی بسته‌ها از ساعت شروع می‌شود. |
| پورت فورواردشده جواب نمی‌دهد | سرویس روی سرور خارج باید روی `0.0.0.0` یا IP تانل گوش بدهد. |
| با `sit` و `ip6ip6` نمی‌شود پورت فوروارد کرد | این دو فقط IPv6 حمل می‌کنند؛ به‌جایشان از `6to4` استفاده کنید. |

</details>

<details>
<summary>ساخت از سورس</summary>

برای ساخت C-Tunnel v2.2.1 از سورس، Go نسخهٔ 1.26.2 یا جدیدتر لازم است.

```bash
git clone https://github.com/CIAUB/C-Tunnel.git
cd C-Tunnel
go test ./...
sudo bash install.sh                  # build and install from this checkout
bash scripts/build-release.sh 2.2.1   # release assets and SHA256SUMS in dist/
```

**انتشار نسخه‌ی جدید:** نسخه را در `pkg/version/version.go` عوض کنید، commit کنید و یک tag بفرستید
(`git tag v0.1.1 && git push origin v0.1.1`). GitHub Actions تست‌ها را اجرا می‌کند، همه‌ی فایل‌ها را
همراه با `SHA256SUMS` می‌سازد و Release را منتشر می‌کند؛ دستور نصب از همان لحظه نسخه‌ی جدید را
می‌گیرد. ساختار کد در [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) توضیح داده شده است.

> روش‌های UDP-Crypt بسته‌ها را برای فیلترهای ساده شبیه DTLS، QUIC، RTP و بقیه نشان می‌دهند، ولی پیاده‌سازی کامل آن پروتکل‌ها نیستند.

</details>

## لایسنس

C-Tunnel نرم‌افزار آزاد با لایسنس [AGPL-3.0](LICENSE) است. شرایط ذکر منبع و نام تجاری در [NOTICE](NOTICE) آمده است.

بخش منیج (تانل‌ها، وضعیت، هلث‌چک، Exit Health، متریک‌ها، ری‌استارت خودکار، پروکسی داخلی و مسیر فایل‌ها) از بک‌پک برداشته شده است:
**Based on BackPack by Amin Mohammadi (AminMGMT)** — https://github.com/AminMGMT/BackPack

Based on C-Tunnel by CIAUB

https://github.com/CIAUB/C-Tunnel

## ارتباط

[Telegram](https://t.me/CiAUB_CH) · [GitHub Issues](https://github.com/CIAUB/C-Tunnel/issues) · [NOWPayments](https://nowpayments.io/embeds/donation-widget?api_key=8373139c-0aec-4e38-b34c-88dd005cfc1c)
