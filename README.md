<p align="center"><img src="assets/ctunnel-hero.svg" alt="C-Tunnel" width="960"></p>

<p align="center"><b>English</b> · <a href="README_FA.md">فارسی</a> · <a href="README_RU.md">Русский</a></p>

<p align="center">
  <a href="https://github.com/CIAUB/C-Tunnel/releases/latest"><img src="https://img.shields.io/github/v/release/CIAUB/C-Tunnel?color=b91c1c&amp;label=release" alt="Latest public release"></a>
  <a href="https://tooomm.github.io/github-release-stats/?username=ciaub&amp;repository=C-Tunnel"><img src="https://img.shields.io/github/downloads/CIAUB/C-Tunnel/total.svg?color=0d9488&amp;label=Downloads&amp;logo=github&amp;logoColor=white" alt="Total live downloads"></a>
  <a href="https://github.com/CIAUB/C-Tunnel/actions/workflows/ci.yml"><img src="https://github.com/CIAUB/C-Tunnel/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/Go-1.26.2%2B-00ADD8?logo=go&amp;logoColor=white" alt="Go 1.26.2+">
  <img src="https://img.shields.io/badge/Linux-amd64%20%7C%20arm64%20%7C%20armv7-333?logo=linux&amp;logoColor=white" alt="Linux amd64, arm64, armv7">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-525252" alt="AGPL-3.0"></a>
  <a href="https://t.me/CiAUB_CH"><img src="https://img.shields.io/badge/Telegram-@CiAUB__CH-26A5E4?logo=telegram&amp;logoColor=white" alt="Telegram"></a>
</p>

# C-Tunnel

Forward ports from a server in Iran to one or more servers abroad (Kharej). Track [live release downloads](https://tooomm.github.io/github-release-stats/?username=ciaub&repository=C-Tunnel) via GitHub Releases — this guide describes the **v2.2.2 source revision** in this tree.

## Project sponsor

<div align="center">
<table>
  <thead>
    <tr>
      <th align="center">⚡ Official Sponsor · <a href="https://t.me/WebdadeBot?start=cb_cia">Webdade (@WebdadeBot)</a></th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td align="center">
        <br>
        <a href="https://t.me/WebdadeBot?start=cb_cia">
          <img src="assets/webdade-promo.gif" alt="Webdade — Iran &amp; Kharej Cloud Servers on Telegram" width="300">
        </a>
        <h3>Both ends of your tunnel — inside one Telegram bot</h3>
        <p><b>Iran 🇮🇷 &amp; Abroad 🇳🇱 🇩🇪 🇺🇸</b> · No website, no registration</p>
        <p>
          ✅ <b>Deliver first, pay later</b> — spin up your tunnel and keep it only if you like it<br>
          ⏱️ <b>Hourly billing</b> — affordable route and protocol testing<br>
          🔁 <b>Instant IP swap</b> — replace filtered IPs directly inside the bot<br>
          📦 <b>20× traffic</b> — on monthly Germany &amp; Netherlands plans<br>
          🛠️ <b>Full Telegram control</b> — power, reboot, reinstall, backups &amp; snapshots
        </p>
        <p>
          <a href="https://t.me/WebdadeBot?start=cb_cia"><img src="https://img.shields.io/badge/Start_%40WebdadeBot-26A5E4?style=for-the-badge&amp;logo=telegram&amp;logoColor=white" alt="Start @WebdadeBot on Telegram"></a>
        </p>
        <sub><i>Cloud servers, right inside Telegram.</i></sub>
        <br><br>
      </td>
    </tr>
  </tbody>
</table>
</div>

1. [Install](#install)
2. [Choose a method](#choose-a-method)
3. [Connect both peers](#connect-both-peers)
4. [Forward the client IP](#forward-the-client-ip)
5. [Open the web panel](#open-the-web-panel)
6. [AI & MCP server](#ai--mcp-server)
7. [Install offline](#install-offline)
8. [What's new in v2.2.2](#whats-new-in-v222)
9. [License and changes](#license-and-changes)

## Install

On **both servers**, use Linux with systemd and open a root Bash shell. Allow the ports or IP protocols required by the method you choose.

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/CIAUB/C-Tunnel/main/install.sh)
```

The installer on public `main` downloads the [latest public stable release](https://github.com/CIAUB/C-Tunnel/releases/latest) and checks its SHA-256 sums. To install this revision before release, use an offline bundle built from this source tree.

## Choose a method

This source tree offers **23 active methods**, with **11 in Direct** and **20 in Reverse**. All 23 support IPv4 and IPv6 peer addresses.

| Available in | Methods |
| --- | --- |
| Direct and Reverse | `ipip`, `gre`, `xgre`, `stealth-tcp`, `stealth-ws` |
| Direct only | `wireguard`, `eoip`, `vxlan` |
| Reverse only | `faketcp`, `tcp`, `tcpmux`, `ws`, `wsmux`, `wss`, `wssmux`, `udp`, `quic-datagram` |
| **C-Tunnel Originals · Core Engines** (Reverse) | `atlas`, `helios` |
| **C-Tunnel Originals · Gaming** (Direct and Reverse) | `game-udp`, `game-fec`, `game-dup`, `game-kcp` *(Reverse L4)* |

Choose **C-Tunnel Originals** in the CLI or web panel. **Core Engines** groups Atlas and Helios for Reverse tunnels. Under **Gaming**, use `game-udp` for direct delivery, `game-fec` for loss recovery, `game-dup` for redundant delivery, or `game-kcp` for Reverse Layer 4 Fast-KCP port forwarding without a TUN interface.

**Fake TCP** (`faketcp`) is a Reverse Layer 4 transport that carries encrypted TCP and UDP streams inside 20-byte TCP-like framed UDP packets with a 3-way handshake, AEAD encryption, keepalive, replay protection, optional RST guard, and zero raw-socket requirement.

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

To compare transports, start **Connection Test** on Iran and paste its test link on Kharej. Choose **All Methods** or **Select Methods**. All 23 methods support IPv4 and IPv6 tests. Generate a fresh link for each address family and keep it private. Each tested protocol performs genuine end-to-end transport and protocol handshake verification plus bidirectional payload round-trip checks with stage-by-stage diagnostics (`control`, `dial`, `tls`, `handshake`, `auth`, `roundtrip`, `timeout`, `mismatch`, `ok`) — eliminating false positives across `atlas`, `helios`, `faketcp`, `game-kcp`, `ws`, `wsmux`, `wss`, `wssmux`, `quic-datagram`, gaming, and kernel carriers. Raw IP probes need raw socket privileges.

If the control UDP port does not answer, updated peers can coordinate Layer 4 tests and return the final report over the pinned TCP test listener. Keep the TCP test port and the transport’s own tunnel port reachable. A UDP transport still needs its UDP path.

For a TCP measurement through a paired Atlas tunnel, use a private Iran-side test forward such as `17711=7711` with **Send Real Client IP** off. On Kharej run `ctunnel speedtest-server -listen 127.0.0.1 -port 7711`, then on Iran run `ctunnel linktest -port 17711 127.0.0.1`.

### Resource usage

WSMux reuses buffers and avoids copying received frames into an intermediate buffer. Atlas checks healthy idle paths less often, and shared HTTP transports, buffer pools, goroutines, and state maps are strictly bounded against memory leaks. The panel stores recent samples in a ring buffer. The supplied systemd units tune Go GC (`GOGC=80`) and soft memory targets for 512 MB–1 GB VPS servers: **256 MiB** per engine, **128 MiB** for the web panel, and **96 MiB** each for the agent and built-in proxy.

For an engine instance, `GOMEMLIMIT` sets a soft memory target per Go process. The TCP buffer and UDP queue have separate hard caps. For example, run `sudo systemctl edit ctunnel-engine@NAME.service` on a peer and set:

```ini
[Service]
Environment=GOGC=80 GOMEMLIMIT=512MiB
```

Restart the instance with `sudo systemctl restart ctunnel-engine@NAME.service`.

## Forward the client IP

For public TCP forwards on an interface-less tunnel, first configure the destination to accept **PROXY protocol v2**. Then enable **Send Real Client IP** on both peers to pass the client’s IPv4 or IPv6 address and port.

If only Kharej enables the option, the destination receives a PROXY v2 LOCAL header without the client address. If Kharej disables it, the destination receives the application stream directly. Match the setting on both peers when either peer runs v2.2.0.

## Open the web panel

From `sudo ctunnel`, open **Web Panel → Start** and use the printed URL and login code (or open the passwordless link from the Telegram bot, which enforces a strict 30-minute server-side expiration and auto-updates `/start` status messages live). Use a trusted connection or set up HTTPS before sending the login code over a public network. The panel features a persistent **English (LTR) / فارسی (RTL)** language switcher, a mirrored bidirectional **Traffic now** overview with 100% full-width partial timeline scaling and halo hover markers, minimalist 2-up tunnel cards with zero-DOM-churn live updates, an interactive 24-hour Auto-Restart analog clock, ultra-light offscreen-sprite seasonal snowfall, dark charcoal and milky light themes with 7 accent colors, and a responsive mobile layout with zero horizontal overflow.

![Web panel overview showing host metrics and traffic](assets/panel-overview.png)

![Web panel tunnels view showing status and controls](assets/panel-tunnels.png)

## AI & MCP server

C-Tunnel includes a native **Model Context Protocol (MCP)** server (`ctunnel mcp`) built directly into the Go binary with zero external runtime dependencies. Connect **Claude Code**, **Codex**, **Cursor**, or **Antigravity** over `stdio` (local or SSH) or authenticated local Streamable HTTP (`--http 127.0.0.1:8765` with `--token` / `CTUNNEL_MCP_TOKEN`) to inspect tunnels, diagnose kernel routes and redacted logs, run end-to-end transport verification, manage backups, or run in `--read-only` audit mode across **19 tools**, **4 resources**, and **3 guided prompts**.

See the full setup and reference guide in [`docs/MCP.md`](docs/MCP.md).

## Install offline

Download the bundle for your server on a connected device and transfer it to the target. Before disconnecting the target, install the utilities your method needs, such as `iproute2` and `iptables` for interface-based forwarding and `wireguard-tools` for WireGuard.

**Latest public release** · [amd64](https://github.com/CIAUB/C-Tunnel/releases/latest/download/ctunnel-offline-amd64.zip) · [arm64](https://github.com/CIAUB/C-Tunnel/releases/latest/download/ctunnel-offline-arm64.zip) · [armv7](https://github.com/CIAUB/C-Tunnel/releases/latest/download/ctunnel-offline-armv7.zip)

Extract the correct archive in an empty directory and run the bundled installer. This example uses amd64.

```bash
unzip -q ctunnel-offline-amd64.zip
sudo bash ctunnel-offline/install.sh
```

The bundled installer verifies checksums locally. If `unzip` is unavailable, use the corresponding `.tar.gz` from the release.

## What's new in v2.2.2

- **Live Adoption ([GitHub Release Stats](https://tooomm.github.io/github-release-stats/?username=ciaub&repository=C-Tunnel))**: Production-hardened across diverse Iran–Kharej network paths and low-resource VPS deployments.
- **Native C-Tunnel MCP Server (`ctunnel mcp`)**: Built-in MCP server with **19 tools**, **4 resources**, and **3 prompts** over `stdio` and authenticated local Streamable HTTP (`--http`, `--read-only`), with secret redaction and copy-paste configs for Claude Code, Codex, Cursor, and Antigravity in [`docs/MCP.md`](docs/MCP.md).
- **Restored `game-kcp` & `Fake TCP` (`faketcp`)**: Restored `game-kcp` (Gaming Fast-KCP L4, bringing active methods to **23**) alongside `faketcp`, both fully integrated across CLI, Web Panel, `ctunnel://v1_` links, `ctunnel mcp`, and end-to-end Connection Test.
- **Minimalist 2-Up Tunnel Cards, Mirrored `Traffic now` & Interactive Clock**: Calm 2-cards-per-row tunnel layout with right-anchored sparklines and zero-DOM-churn live patching, mirrored split-axis download/upload traffic chart with 100% full-width partial timeline scaling and halo hover markers, interactive 24-hour Auto-Restart analog clock, ultra-light offscreen-sprite seasonal snowfall (`6–12px`, `dpr=1`, dirty-rect clearing), `gzip`/`ETag 304`, persistent EN (LTR) / فارسی (RTL) switcher, and zero horizontal overflow on mobile.
- **Bilingual Telegram Bot (`en` / `fa`) & Clean CLI Labels**: Automatic Telegram `language_code` detection with a Management Menu language switcher, live auto-updating `/start` status messages, strict 30-minute server-side expiration for passwordless panel login links (with clean unauthenticated login and stale cookie cleanup), and clean English-only CLI terminal gaming labels.
- **Upgraded End-to-End Connection Test (Zero False Positives)**: Genuine end-to-end transport and protocol handshake plus bidirectional payload round-trip verification with stage-by-stage diagnostics (`control`, `dial`, `tls`, `handshake`, `auth`, `roundtrip`, `timeout`, `mismatch`, `ok`) across all 23 methods.
- **Stability, CPU/RAM Leak Fixes & `xgre` Routing**:
  - Fixed `xgre` / `xgre-ip` / `bareudp` multipath **`proto static`** stability with strictly tunnel-scoped route cleanup and automatic active `ctunnel@*.service` upgrade migration in `install.sh`.
  - Eliminated deep **CPU leaks and busy-loops** (reconnect/poll storms, idle KCP/`pathctl` wakeups, and redundant `systemctl` forks) alongside goroutine, HTTP transport, buffer pool, and map memory leak fixes (`GOGC=80` and tuned `GOMEMLIMIT` for 512 MB–1 GB VPS servers).
  - Fixed single-press `9` exit in the CLI right after a fresh installation.
  - Fixed **L4 TCP high-concurrency CPU-cliff** with adaptive host-RAM `GOMEMLIMIT` sizing in `ctunnel-engine@.service` (`256–384 MiB` on 512 MB–1 GB VPS up to `4 GiB` on large multi-core servers, honoring explicit overrides), idle copy-buffer demotion (`64 KiB → 8 KiB`) in `pkg/l4`, preserved `halfCloseIdle` deadlines, 30-second TCP keepalives, vacated mux slot zeroing, and hardened reconnect/accept backoff — plus non-destructive `SIGUSR1` live diagnostics (`kill -USR1 <pid>`) in `ctunnel-engine`.
  - Verified **full-fleet `pprof` & real-kernel stress optimizations**: `-61%` total heap allocations via zero-alloc `pkg/hostip` TTL caching (eliminating per-connection `NetlinkRIB` overhead), `-79%` `faketcp` allocations & `+24%` throughput, `-95%` UDP/`game-kcp` idle CPU with `0` FD/goroutine leaks, `-60%` Atlas/L4 mutex contention, `pkg/streamtls` idle `16 KiB` frame-buffer pooling (`-107 MiB` RSS at 5,000 connections), and WAN `95ms` reverse-pool burst tuning.
- **Secure Fleet Update (Web Panel & CLI)**: Update all paired tunneled servers together (remote peers first, hub last) from **Manage → Updates → Update All Servers** in the Web Panel or **Update → Fleet Update** in the CLI using pinned official GitHub releases (direct pull or hub-relayed through tunnels) or auto-matched multi-arch offline `.tar.gz` bundles (`amd64`/`arm64`/`armv7`), protected by overlay-only RPC (`127.0.0.1` + tunnel IPs), HKDF-SHA256 + ChaCha20-Poly1305 AEAD, anti-replay nonces, streaming `.tar.gz` validation (`SHA256SUMS` + ELF arch check + optional Ed25519 hook), atomic rollback, and per-server `FleetUpdateDisabled` kill-switch.

## License and changes

[AGPL-3.0](LICENSE) · [Third-party notices](NOTICE) · [v2.2.2 changelog](CHANGELOG.md#222)
