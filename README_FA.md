<p align="center"><img src="assets/ctunnel-hero.svg" alt="C-Tunnel" width="960"></p>

<p align="center"><a href="README.md">English</a> · <b>فارسی</b> · <a href="README_RU.md">Русский</a></p>

<p align="center">
  <a href="https://github.com/CIAUB/C-Tunnel/releases/latest"><img src="https://img.shields.io/github/v/release/CIAUB/C-Tunnel?color=b91c1c&amp;label=release" alt="آخرین انتشار عمومی"></a>
  <a href="https://github.com/CIAUB/C-Tunnel/actions/workflows/ci.yml"><img src="https://github.com/CIAUB/C-Tunnel/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/Go-1.26.2%2B-00ADD8?logo=go&amp;logoColor=white" alt="Go 1.26.2+">
  <img src="https://img.shields.io/badge/Linux-amd64%20%7C%20arm64%20%7C%20armv7-333?logo=linux&amp;logoColor=white" alt="Linux amd64, arm64, armv7">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-525252" alt="AGPL-3.0"></a>
  <a href="https://t.me/CiAUB_CH"><img src="https://img.shields.io/badge/Telegram-@CiAUB__CH-26A5E4?logo=telegram&amp;logoColor=white" alt="تلگرام"></a>
</p>

# C-Tunnel

پورت‌ها را از یک سرور ایران به یک یا چند سرور خارج هدایت کنید. این راهنما مربوط به **بازبینی v2.2.1 در همین درخت کد** است.

1. [نصب](#نصب)
2. [انتخاب روش](#انتخاب-روش)
3. [اتصال دو سرور](#اتصال-دو-سرور)
4. [آدرس واقعی کاربر](#آدرس-واقعی-کاربر)
5. [پنل وب](#پنل-وب)
6. [نصب آفلاین](#نصب-آفلاین)
7. [مجوز و تغییرات](#مجوز-و-تغییرات)

## حامی پروژه

وبداده (Webdade) حامی پروژهٔ C-Tunnel است.

<p align="center">
  <a href="https://t.me/WebdadeBot?start=cb_cia"><img src="assets/sponsor.png" alt="Webdade (وبداده)" width="320"></a>
</p>
<p align="center">
  <a href="https://t.me/WebdadeBot?start=cb_cia"><strong>ورود به ربات وبداده در تلگرام</strong></a> · <a href="assets/sponsor_promo.mp4">تماشای ویدیو (MP4، ۱۲ ثانیه)</a>
</p>

## نصب

روی **هر دو سرور** از لینوکس با systemd استفاده کنید. دستور را در Bash با دسترسی root اجرا کنید و پورت‌ها یا پروتکل‌های IP لازم برای روش انتخابی را باز کنید.

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/CIAUB/C-Tunnel/main/install.sh)
```

نصب‌کنندهٔ شاخهٔ عمومی `main`، [آخرین انتشار پایدار عمومی](https://github.com/CIAUB/C-Tunnel/releases/latest) را می‌گیرد و صحت فایل‌ها را با SHA-256 بررسی می‌کند. برای نصب این بازبینی پیش از انتشار، از بستهٔ آفلاینی استفاده کنید که از همین درخت کد ساخته شده است.

## انتخاب روش

این درخت کد **۱۸ روش فعال** دارد. **۱۱ روش در Direct** و **۱۵ روش در Reverse** در دسترس‌اند. هر ۱۸ روش آدرس IPv4 و IPv6 را برای دو سر تونل می‌پذیرند.

| حالت | روش‌ها |
| --- | --- |
| Direct و Reverse | `ipip`، `gre`، `xgre`، `stealth-tcp`، `stealth-ws`، `game-udp`، `game-fec`، `game-dup` |
| فقط Direct | `wireguard`، `eoip`، `vxlan` |
| فقط Reverse | `tcp`، `tcpmux`، `wss`، `wssmux`، `udp`، `quic-datagram`، `atlas` |

در **Direct**، ایران به خارج وصل می‌شود و تونل رابط شبکه دارد. در **Reverse**، خارج به ایران وصل می‌شود. در Reverse، روش‌های L4 پورت‌های TCP و UDP را بدون رابط تونل هدایت می‌کنند. روش‌های Stealth و Gaming نیز در Reverse امکان هدایت بدون رابط را دارند. Atlas برای TCP و UDP از یک پورت استفاده می‌کند و هویت شنونده را با اثر انگشت TLS 1.3 می‌سنجد.

تونل‌های موجود **Legacy Direct L4** با همان جهت قابل مدیریت‌اند. بازیابی بکاپ هشدار می‌دهد که ایران همچنان به خارج وصل می‌شود. برای مهاجرت، روی هر دو سرور یک تونل Reverse جدا بسازید و آزمایش کنید، سپس تونل قدیمی را از مدار خارج کنید.

## اتصال دو سرور

1. با `sudo ctunnel` وارد **Setup Iran** شوید. IPv4 یا IPv6 و روش تونل را انتخاب کنید، سپس آدرس همتا و پورت‌های موردنیاز را وارد کنید.
2. روی سرور دیگر، در **Setup Kharej** لینک `ctunnel://` را وارد کنید. خانوادهٔ IP در لینک حفظ می‌شود. لینک حاوی توکن تونل است و باید آن را از مسیر خصوصی و مورد اعتماد بفرستید.
3. برای رمزنگاری جریان با اثر انگشت ثابت، در صورت امکان ابتدا شنونده را بسازید و لینک آن را در سمت اتصال‌گیرنده وارد کنید. اگر سمت اتصال‌گیرنده را زودتر ساخته‌اید، لینک برگشتی شنونده لازم است. مطمئن شوید اثر انگشت به همتای موردنظر تعلق دارد.
4. `sudo ctunnel status` را اجرا کنید و یک پورت هدایت‌شده را با ترافیک واقعی بررسی کنید.

برای مقایسهٔ روش‌ها، **Connection Test** را روی ایران شروع کنید و لینک تست را روی خارج وارد کنید. **All Methods** یا **Select Methods** را انتخاب کنید. هر ۱۸ روش با IPv4 و IPv6 قابل آزمایش‌اند. برای هر خانوادهٔ IP لینک تازه بسازید و آن را خصوصی نگه دارید. Atlas و QUIC DATAGRAM از شنوندهٔ موقت با پین کلید عمومی استفاده می‌کنند. تأخیر و افت با دیتاگرام UDP و سرعت با جریان TCP سنجیده می‌شود. آزمون‌های IP خام به مجوز سوکت خام نیاز دارند.

برای سنجش TCP از مسیر یک تونل Atlas، روی ایران یک هدایت آزمایشی خصوصی مانند `17711=7711` تعریف کنید و **Send Real Client IP** را برای تونل آزمایشی خاموش بگذارید. روی خارج `ctunnel speedtest-server -listen 127.0.0.1 -port 7711` و سپس روی ایران `ctunnel linktest -port 17711 127.0.0.1` را اجرا کنید.

در Atlas، متغیر `GOMEMLIMIT` هدف نرم حافظهٔ هر پردازش Go را تعیین می‌کند. مقدار پیش‌فرض Atlas در صورت تنظیم‌نشدن ۵۱۲ MiB است. بافر TCP و صف UDP سقف سخت جداگانه دارند. برای نمونه، روی یکی از همتاها `sudo systemctl edit ctunnel-engine@NAME.service` را اجرا کنید و این تنظیم را وارد کنید.

```ini
[Service]
Environment=GOMEMLIMIT=512MiB
```

واحد را با `sudo systemctl restart ctunnel-engine@NAME.service` راه‌اندازی مجدد کنید.

## آدرس واقعی کاربر

برای هدایت عمومی TCP در تونل بدون رابط، اول مقصد را برای دریافت **PROXY protocol v2** آماده کنید. سپس **Send Real Client IP** را روی هر دو همتا فعال کنید تا آدرس IPv4 یا IPv6 و پورت کاربر به مقصد برسد.

اگر گزینه فقط روی خارج فعال باشد، مقصد هدر PROXY v2 از نوع LOCAL را بدون آدرس کاربر دریافت می‌کند. اگر گزینه روی خارج خاموش باشد، جریان برنامه مستقیماً به مقصد می‌رسد. اگر یکی از همتاها v2.2.0 است، گزینه را در هر دو سمت یکسان تنظیم کنید.

## پنل وب

در `sudo ctunnel` به **Web Panel → Start** بروید و از آدرس و کد ورود نمایش‌داده‌شده استفاده کنید. پیش از ارسال کد ورود در شبکهٔ عمومی، از اتصال مورد اعتماد یا HTTPS استفاده کنید.

![نمای کلی پنل وب با وضعیت سرور و ترافیک](assets/panel-overview.png)

![نمای تونل‌ها با وضعیت و دکمه‌های مدیریت](assets/panel-tunnels.png)

## نصب آفلاین

روی دستگاه متصل به اینترنت، بستهٔ متناسب با معماری سرور را دانلود کنید و به سرور انتقال دهید. پیش از قطع اینترنت، ابزارهای موردنیاز را نصب کنید، مانند `iproute2` و `iptables` برای هدایت از طریق رابط شبکه و `wireguard-tools` برای WireGuard.

**آخرین انتشار عمومی** · [amd64](https://github.com/CIAUB/C-Tunnel/releases/latest/download/ctunnel-offline-amd64.zip) · [arm64](https://github.com/CIAUB/C-Tunnel/releases/latest/download/ctunnel-offline-arm64.zip) · [armv7](https://github.com/CIAUB/C-Tunnel/releases/latest/download/ctunnel-offline-armv7.zip)

بسته را در یک پوشهٔ خالی باز کنید و نصب‌کنندهٔ همراه آن را اجرا کنید. این نمونه برای amd64 است.

```bash
unzip -q ctunnel-offline-amd64.zip
sudo bash ctunnel-offline/install.sh
```

نصب‌کنندهٔ همراه بسته، صحت فایل‌ها را محلی بررسی می‌کند. اگر `unzip` ندارید، فایل `.tar.gz` همان انتشار را بگیرید.

## مجوز و تغییرات

[مجوز AGPL-3.0](LICENSE) · [اطلاعیه‌های نرم‌افزارهای وابسته](NOTICE) · [تغییرات v2.2.1](CHANGELOG.md#221)
