<p align="center"><img src="assets/ctunnel-hero.svg" alt="C-Tunnel" width="960"></p>

<p align="center"><b>English</b> · <a href="README_FA.md">فارسی</a> · <a href="README_RU.md">Русский</a></p>

<p align="center">
  <a href="https://github.com/CIAUB/C-Tunnel/releases/latest"><img src="https://img.shields.io/github/v/release/CIAUB/C-Tunnel?color=b91c1c&amp;label=release" alt="Latest public release"></a>
  <a href="https://github.com/CIAUB/C-Tunnel/actions/workflows/ci.yml"><img src="https://github.com/CIAUB/C-Tunnel/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/Go-1.26.2%2B-00ADD8?logo=go&amp;logoColor=white" alt="Go 1.26.2+">
  <img src="https://img.shields.io/badge/Linux-amd64%20%7C%20arm64%20%7C%20armv7-333?logo=linux&amp;logoColor=white" alt="Linux amd64, arm64, armv7">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-525252" alt="AGPL-3.0"></a>
  <a href="https://t.me/CiAUB_CH"><img src="https://img.shields.io/badge/Telegram-@CiAUB__CH-26A5E4?logo=telegram&amp;logoColor=white" alt="Telegram"></a>
</p>

# C-Tunnel

Forward ports from a server in Iran to one or more servers abroad (Kharej). This guide describes the **v2.2.1 source revision** in this tree.

1. [Install](#install)
2. [Choose a method](#choose-a-method)
3. [Connect both peers](#connect-both-peers)
4. [Forward the client IP](#forward-the-client-ip)
5. [Open the web panel](#open-the-web-panel)
6. [Install offline](#install-offline)
7. [License and changes](#license-and-changes)

## Project sponsor

[Webdade](https://t.me/WebdadeBot?start=cb_cia) sponsors C-Tunnel.

## Install

On **both servers**, use Linux with systemd and open a root Bash shell. Allow the ports or IP protocols required by the method you choose.

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/CIAUB/C-Tunnel/main/install.sh)
```

The installer on public `main` downloads the [latest public stable release](https://github.com/CIAUB/C-Tunnel/releases/latest) and checks its SHA-256 sums. To install this revision before release, use an offline bundle built from this source tree.

## Choose a method

This source tree offers **21 active methods**, with **11 in Direct** and **18 in Reverse**. All 21 support IPv4 and IPv6 peer addresses.

| Available in | Methods |
| --- | --- |
| Direct and Reverse | `ipip`, `gre`, `xgre`, `stealth-tcp`, `stealth-ws` |
| Direct only | `wireguard`, `eoip`, `vxlan` |
| Reverse only | `tcp`, `tcpmux`, `ws`, `wsmux`, `wss`, `wssmux`, `udp`, `quic-datagram` |
| **C-Tunnel Originals · Core Engines** (Reverse) | `atlas`, `helios` |
| **C-Tunnel Originals · Gaming** (Direct and Reverse) | `game-udp`, `game-fec`, `game-dup` |

Choose **C-Tunnel Originals** in the CLI or web panel. **Core Engines** groups Atlas and Helios for Reverse tunnels. Under **Gaming**, use `game-udp` for direct delivery, `game-fec` for loss recovery or `game-dup` for redundant delivery.

**Reverse WebSocket** is back under **Layer 4**. Choose `ws` or `wsmux` for WebSocket, or `wss` or `wssmux` for WebSocket over TLS. The `mux` variants share a connection across streams.

**Atlas** uses TCP and UDP on the same port. **Helios** needs only TCP between the servers. It carries TCP streams and UDP forwards over one pinned TLS 1.3 connection. Packet loss can delay all streams. Update both peers before pairing Helios with a new setup link.

In **Direct**, Iran connects to Kharej and the tunnel uses a network interface. In **Reverse**, Kharej connects to Iran. Reverse L4 forwards TCP and UDP ports without a tunnel interface. Reverse Stealth and Gaming also offer optional zero-interface forwarding.

Existing **Legacy Direct L4** tunnels keep their direction and remain manageable. Backup restore warns that Iran still connects to Kharej. To migrate, set up and test a separate Reverse tunnel on both peers, then retire the old tunnel.

## Connect both peers

1. Run `sudo ctunnel`, open **Setup Iran**, choose IPv4 or IPv6, pick a method and enter the peer address and forwarded ports.
2. On the other server, open **Setup Kharej** and import the `ctunnel://` link. The link keeps the IP family. Share it through a trusted private channel because it carries the tunnel token.
3. For pinned stream encryption, start at the listener when possible and import its link on the dialer. A dialer created first needs the listener’s return link. Check that the listener fingerprint comes from the intended peer.
4. Run `sudo ctunnel status` and send traffic through an actual forwarded port.

New setup links start with `ctunnel://v1_`. Update the receiving server before importing one. Older links still work. In the web panel, **Copy** copies the entire link, including the part outside the visible field.

To compare transports, start **Connection Test** on Iran and paste its test link on Kharej. Choose **All Methods** or **Select Methods**. All 21 methods support IPv4 and IPv6 tests. Generate a fresh link for each address family and keep it private. Atlas, Helios and QUIC DATAGRAM use a temporary pinned listener, UDP echo for latency and loss, and TCP streams for throughput. Raw IP probes need raw socket privileges.

If the control UDP port does not answer, updated peers can coordinate Layer 4 tests and return the final report over the pinned TCP test listener. Keep the TCP test port and the transport’s own tunnel port reachable. A UDP transport still needs its UDP path.

For a TCP measurement through a paired Atlas tunnel, use a private Iran-side test forward such as `17711=7711` with **Send Real Client IP** off. On Kharej run `ctunnel speedtest-server -listen 127.0.0.1 -port 7711`, then on Iran run `ctunnel linktest -port 17711 127.0.0.1`.

### Resource usage

WSMux reuses buffers and avoids copying received frames into an intermediate buffer. Atlas checks healthy idle paths less often. The panel stores recent samples in a ring buffer. The supplied systemd units set soft Go memory limits of 512 MiB per engine and 192 MiB for the panel.

For Atlas, `GOMEMLIMIT` sets a soft memory target for each Go engine process. Atlas defaults to 512 MiB when unset. The TCP buffer and UDP queue have separate hard caps. For example, run `sudo systemctl edit ctunnel-engine@NAME.service` on a peer and set:

```ini
[Service]
Environment=GOMEMLIMIT=512MiB
```

Restart the instance with `sudo systemctl restart ctunnel-engine@NAME.service`.

## Forward the client IP

For public TCP forwards on an interface-less tunnel, first configure the destination to accept **PROXY protocol v2**. Then enable **Send Real Client IP** on both peers to pass the client’s IPv4 or IPv6 address and port.

If only Kharej enables the option, the destination receives a PROXY v2 LOCAL header without the client address. If Kharej disables it, the destination receives the application stream directly. Match the setting on both peers when either peer runs v2.2.0.

## Open the web panel

From `sudo ctunnel`, open **Web Panel → Start** and use the printed URL and login code. Use a trusted connection or set up HTTPS before sending the login code over a public network.

![Web panel overview showing host metrics and traffic](assets/panel-overview.png)

![Web panel tunnels view showing status and controls](assets/panel-tunnels.png)

## Install offline

Download the bundle for your server on a connected device and transfer it to the target. Before disconnecting the target, install the utilities your method needs, such as `iproute2` and `iptables` for interface-based forwarding and `wireguard-tools` for WireGuard.

**Latest public release** · [amd64](https://github.com/CIAUB/C-Tunnel/releases/latest/download/ctunnel-offline-amd64.zip) · [arm64](https://github.com/CIAUB/C-Tunnel/releases/latest/download/ctunnel-offline-arm64.zip) · [armv7](https://github.com/CIAUB/C-Tunnel/releases/latest/download/ctunnel-offline-armv7.zip)

Extract the correct archive in an empty directory and run the bundled installer. This example uses amd64.

```bash
unzip -q ctunnel-offline-amd64.zip
sudo bash ctunnel-offline/install.sh
```

The bundled installer verifies checksums locally. If `unzip` is unavailable, use the corresponding `.tar.gz` from the release.

## License and changes

[AGPL-3.0](LICENSE) · [Third-party notices](NOTICE) · [v2.2.1 changelog](CHANGELOG.md#221)
