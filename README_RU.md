<p align="center"><img src="assets/ctunnel-hero.svg" alt="C-Tunnel" width="960"></p>

<p align="center"><a href="README.md">English</a> · <a href="README_FA.md">فارسی</a> · <b>Русский</b></p>

<p align="center">
  <a href="https://github.com/CIAUB/C-Tunnel/releases/latest"><img src="https://img.shields.io/github/v/release/CIAUB/C-Tunnel?color=b91c1c&amp;label=release" alt="Последний публичный релиз"></a>
  <a href="https://github.com/CIAUB/C-Tunnel/actions/workflows/ci.yml"><img src="https://github.com/CIAUB/C-Tunnel/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/Go-1.26.2%2B-00ADD8?logo=go&amp;logoColor=white" alt="Go 1.26.2+">
  <img src="https://img.shields.io/badge/Linux-amd64%20%7C%20arm64%20%7C%20armv7-333?logo=linux&amp;logoColor=white" alt="Linux amd64, arm64, armv7">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-525252" alt="AGPL-3.0"></a>
  <a href="https://t.me/CiAUB_CH"><img src="https://img.shields.io/badge/Telegram-@CiAUB__CH-26A5E4?logo=telegram&amp;logoColor=white" alt="Telegram"></a>
</p>

# C-Tunnel

Перенаправляйте порты с сервера в Иране на один или несколько зарубежных серверов (Kharej). Это руководство описывает **ревизию v2.2.1** в этом дереве исходного кода.

1. [Установка](#установка)
2. [Выбор метода](#выбор-метода)
3. [Подключение серверов](#подключение-серверов)
4. [Реальный IP клиента](#реальный-ip-клиента)
5. [Веб-панель](#веб-панель)
6. [Офлайн-установка](#офлайн-установка)
7. [Лицензия и изменения](#лицензия-и-изменения)

## Спонсор проекта

Webdade (وبداده) поддерживает проект C-Tunnel.

<p align="center">
  <a href="https://t.me/WebdadeBot?start=cb_cia"><img src="assets/sponsor.png" alt="Webdade (وبداده)" width="320"></a>
</p>
<p align="center">
  <a href="https://t.me/WebdadeBot?start=cb_cia"><strong>Открыть бота Webdade в Telegram</strong></a> · <a href="assets/sponsor_promo.mp4">Смотреть видео (MP4, 12 с)</a>
</p>

## Установка

На **обоих серверах** используйте Linux с systemd. Выполните команду в Bash от имени root. Разрешите порты или IP-протоколы, которые нужны выбранному методу.

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/CIAUB/C-Tunnel/main/install.sh)
```

Установщик из публичной ветки `main` загружает [последний стабильный публичный релиз](https://github.com/CIAUB/C-Tunnel/releases/latest) и проверяет контрольные суммы SHA-256. Для установки этой ревизии до публикации используйте офлайн-пакет, собранный из этого дерева исходного кода.

## Выбор метода

В этом дереве исходного кода доступны **18 методов**, из них **11 в Direct** и **15 в Reverse**. Все 18 поддерживают IPv4 и IPv6 в адресах узлов.

| Режим | Методы |
| --- | --- |
| Direct и Reverse | `ipip`, `gre`, `xgre`, `stealth-tcp`, `stealth-ws`, `game-udp`, `game-fec`, `game-dup` |
| Только Direct | `wireguard`, `eoip`, `vxlan` |
| Только Reverse | `tcp`, `tcpmux`, `wss`, `wssmux`, `udp`, `quic-datagram`, `atlas` |

В режиме **Direct** сервер в Иране подключается к Kharej, а туннель использует сетевой интерфейс. В режиме **Reverse** Kharej подключается к серверу в Иране. Методы L4 в Reverse перенаправляют порты TCP и UDP без туннельного интерфейса. Stealth и Gaming также предлагают перенаправление без интерфейса в режиме Reverse. Atlas использует один порт для TCP и UDP и проверяет закреплённый отпечаток принимающего узла по TLS 1.3.

Существующие туннели **Legacy Direct L4** сохраняют направление подключения и остаются доступны для управления. При восстановлении резервной копии появится предупреждение, что сервер в Иране по-прежнему подключается к Kharej. Для перехода настройте и проверьте отдельный туннель Reverse на обоих серверах, затем отключите старый туннель.

## Подключение серверов

1. Запустите `sudo ctunnel` и откройте **Setup Iran**. Выберите IPv4 или IPv6 и метод туннеля, затем укажите адрес второго узла и порты для перенаправления.
2. На втором сервере откройте **Setup Kharej** и импортируйте ссылку `ctunnel://`. Семейство IP сохранится. Ссылка содержит токен туннеля, поэтому передавайте её по доверенному закрытому каналу.
3. При шифровании потока с закреплённым отпечатком по возможности начните с принимающего узла и импортируйте его ссылку на подключающемся узле. Если подключающийся узел настроен первым, ему нужна ответная ссылка принимающего узла. Убедитесь, что отпечаток принадлежит нужному узлу.
4. Запустите `sudo ctunnel status` и проверьте передачу трафика через перенаправленный порт.

Чтобы сравнить методы, запустите **Connection Test** на сервере в Иране и вставьте ссылку на Kharej. Выберите **All Methods** или **Select Methods**. Все 18 методов доступны для IPv4 и IPv6. Создайте отдельную ссылку для каждого семейства адресов и храните её в секрете. Atlas и QUIC DATAGRAM используют временный сервер с проверкой отпечатка ключа. Задержка и потери измеряются по UDP, скорость — по потокам TCP. Для проверок IP нужны права на работу с сырыми сокетами.

Для проверки TCP через Atlas добавьте закрытое тестовое перенаправление на сервере в Иране, например `17711=7711`, и оставьте **Send Real Client IP** выключенным на тестовом туннеле. На Kharej запустите `ctunnel speedtest-server -listen 127.0.0.1 -port 7711`, затем на сервере в Иране выполните `ctunnel linktest -port 17711 127.0.0.1`.

В Atlas переменная `GOMEMLIMIT` задаёт мягкий целевой объём памяти для каждого процесса Go. По умолчанию Atlas использует 512 МиБ. У буфера TCP и очереди UDP есть отдельные жёсткие ограничения. Например, на одном из узлов выполните `sudo systemctl edit ctunnel-engine@NAME.service` и добавьте следующее.

```ini
[Service]
Environment=GOMEMLIMIT=512MiB
```

Перезапустите экземпляр командой `sudo systemctl restart ctunnel-engine@NAME.service`.

## Реальный IP клиента

Для публичных перенаправлений TCP в туннеле без интерфейса сначала настройте приложение назначения на приём **PROXY protocol v2**. Затем включите **Send Real Client IP** на обоих узлах, чтобы передавать адрес IPv4 или IPv6 и порт клиента.

Если настройка включена только на Kharej, приложение назначения получит заголовок PROXY v2 LOCAL без адреса клиента. Если настройка отключена на Kharej, приложение получит поток напрямую. Если один из узлов работает на v2.2.0, настройка на обоих узлах должна совпадать.

## Веб-панель

В `sudo ctunnel` откройте **Web Panel → Start** и используйте показанные адрес и код входа. Прежде чем передавать код через публичную сеть, используйте доверенное соединение или настройте HTTPS.

![Обзор веб-панели с показателями сервера и трафика](assets/panel-overview.png)

![Список туннелей с состояниями и элементами управления](assets/panel-tunnels.png)

## Офлайн-установка

Скачайте пакет нужной архитектуры на устройстве с интернетом и перенесите его на сервер. До отключения сервера от интернета установите необходимые утилиты, например `iproute2` и `iptables` для перенаправления через интерфейс и `wireguard-tools` для WireGuard.

**Последний публичный релиз** · [amd64](https://github.com/CIAUB/C-Tunnel/releases/latest/download/ctunnel-offline-amd64.zip) · [arm64](https://github.com/CIAUB/C-Tunnel/releases/latest/download/ctunnel-offline-arm64.zip) · [armv7](https://github.com/CIAUB/C-Tunnel/releases/latest/download/ctunnel-offline-armv7.zip)

Распакуйте нужный архив в пустой каталог и запустите установщик из пакета. В примере используется amd64.

```bash
unzip -q ctunnel-offline-amd64.zip
sudo bash ctunnel-offline/install.sh
```

Установщик из пакета проверяет контрольные суммы локально. Если `unzip` недоступен, используйте соответствующий архив `.tar.gz` из релиза.

## Лицензия и изменения

[AGPL-3.0](LICENSE) · [Уведомления о сторонних компонентах](NOTICE) · [Изменения v2.2.1](CHANGELOG.md#221)
