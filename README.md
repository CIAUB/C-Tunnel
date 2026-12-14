<p align="center"><img src="assets/ctunnel-hero.svg" alt="C-Tunnel" width="960"></p>

<p align="center"><b>English</b> · <a href="README_FA.md">فارسی</a> · <a href="README_RU.md">Русский</a></p>

<p align="center">
  <a href="https://github.com/CIAUB/C-Tunnel/releases/latest"><img src="https://img.shields.io/github/v/release/CIAUB/C-Tunnel?color=b91c1c&label=release" alt="Release"></a>
  <a href="https://github.com/CIAUB/C-Tunnel/actions/workflows/ci.yml"><img src="https://github.com/CIAUB/C-Tunnel/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/Go-1.26.2%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.26.2+">
  <img src="https://img.shields.io/badge/Linux-amd64%20%7C%20arm64%20%7C%20armv7-333?logo=linux&logoColor=white" alt="Linux amd64 | arm64 | armv7">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-525252" alt="AGPL-3.0"></a>
  <a href="https://t.me/CiAUB_CH"><img src="https://img.shields.io/badge/Telegram-@CiAUB__CH-26A5E4?logo=telegram&logoColor=white" alt="Telegram"></a>
</p>

# C-Tunnel

Forward ports from one Iran server to one or more Kharej servers. Each peer has its own tunnel, routes and service. Set up both ends from the terminal, then use the web panel to check connectivity and traffic.

## Quick install

Run on **both servers**. Use Linux with systemd and root access. Allow the port or IP protocol required by your chosen transport at both ends.

```bash
curl -fsSLo install.sh https://raw.githubusercontent.com/CIAUB/C-Tunnel/main/install.sh &&
  sudo bash install.sh &&
  sudo ctunnel
```

The installer selects the latest public stable release and verifies its SHA256SUMS. To pin a published release, use `sudo bash install.sh v2.2.1` once that version is public. During staging, extract the v2.2.1 offline bundle and run its `install.sh` locally.

## Connect the two servers

1. Open `sudo ctunnel` and select **Setup Iran**. Choose a method, enter the peer IP and set the ports to forward.
2. Transfer the setup link privately. On the second server, select **Setup Kharej** and paste the link.
3. Run `sudo ctunnel status` to inspect the service and traffic. Send traffic through a forwarded port to check the full path.

### Alternate IPs and failover

In the tunnel form, open **Advanced** and enter the alternate local and peer IPs in matching order. The primary pair plus up to seven alternates are supported. Leave one list empty to reuse that side’s primary IP. Use addresses assigned to your hosts. For native WireGuard and Geneve, Linux routing determines the outgoing source address. Import the setup link on the second server to mirror the pairs and the backup method.

Run the agent on both servers. Allow **UDP 7719** between the configured peer addresses for authenticated path measurements and coordination. If control traffic is unavailable and the data path fails, the two agents try the configured paths and methods independently. Switching restarts the transport. Existing TCP sessions must reconnect.

## Changes in 2.2.1

For manual tunnel creation, answer `y` at `Use IPv6? [y/N]` before method selection or IP detection. Press Enter or answer `n` for IPv4. Imported setup links retain their IP family.

IPv6 peer addresses are supported in 47 of the 52 catalog methods, including kernel, TUN, FRP, L4 and XGRE+FRP tunnels. The CLI, Web Panel and Telegram Bot use the same peer verification. PCK, FakeTCP and the ICMP data tunnel use IPv4. Native SIT and 6to4-GRE require outer IPv4. Raw Direct 6to4 also requires outer IPv4. For 6to4 with IPv6 peers, use the reverse TCP carrier or the direct TURBO/HYPER TCP carrier.

For an interface-less tunnel whose UDP service listens only on `[::1]`, set `Environment=L4_UDP_BACKEND_IPV6=true` in the `[Service]` section of a systemd drop-in for the Kharej `ctunnel-engine@NAME.service` instance. Reload systemd and restart that instance. The default UDP destination is IPv4 loopback.

First configure the destination to accept PROXY protocol v2. For public TCP forwards on interface-less tunnels, enable **Send Real Client IP** on both peers to forward the IPv4 or IPv6 client address and port. With two v2.2.1 engines, changing only this option applies live and open TCP connections keep their original behavior. If only Kharej enables the option, the destination receives a PROXY v2 LOCAL header without a client address. If Kharej disables it, the destination receives the application stream directly. With a v2.2.0 peer, match the option on both peers.

The Web Panel waits for the same peer verification used by the CLI and Telegram Bot, including on multi-lane XGRE+FRP.

[CHANGELOG.md](CHANGELOG.md#221)

## Changes in 2.2.0

- **QUIC DATAGRAM** carries TCP streams and unreliable UDP datagrams over pinned TLS 1.3. Choose Reno or BBR and test with a paired tunnel.
- **Loss handling** adds optional adaptive FEC on supported methods and adjusts KCP ACK timing under load.
- **Connection Test** reports upload and download separately. The panel distinguishes a running service from verified peer connectivity.

[CHANGELOG.md](CHANGELOG.md#220)

### Stream encryption

Enable **Stream encryption** on both peers. TCP and its mux variant use pinned TLS 1.3. Protected WS/WSS use X25519 and ChaCha20-Poly1305 after HTTP Upgrade. WSS also retains outer TLS. Start with the listener (Iran in reverse mode, Kharej in direct mode) and import its setup link on the dialer. The link contains the tunnel token.

Upgrade both ends of protected WS/WSS to 2.2.0 together. When moving a listener, restore its private `/etc/ctunnel/transport-identity.pem` with owner-only permissions before importing its JSON backup.

### Built-in proxy

On Kharej, open **Manage → Built-in Proxy** for SOCKS5 (TCP/UDP) or HTTP/CONNECT. New proxies listen on loopback. Select **Loopback and tunnel IPs** for TUN forwarding. Set credentials before opening a forwarded proxy port to other users. SOCKS5 UDP needs both TCP and UDP forwarded on the same port number at both ends.

## Web panel

In `sudo ctunnel`, open **Web Panel → Start**. Use the URL and login code printed by the menu. The initial panel serves HTTP. Use a trusted connection or configure HTTPS before entering the code over a public network.

### Overview

![Overview showing host metrics and traffic](assets/panel-overview.png)

### Tunnels

![Tunnels view showing individual tunnel status and controls](assets/panel-tunnels.png)

## Offline installation

On a connected device, download the bundle for the target server and transfer it there. Run the following in a new directory containing the archive. The example uses amd64. Replace the filename for ARM.

[amd64](https://github.com/CIAUB/C-Tunnel/releases/latest/download/ctunnel-offline-amd64.zip) · [arm64](https://github.com/CIAUB/C-Tunnel/releases/latest/download/ctunnel-offline-arm64.zip) · [armv7](https://github.com/CIAUB/C-Tunnel/releases/latest/download/ctunnel-offline-armv7.zip)

```bash
unzip -q ctunnel-offline-amd64.zip &&
  sudo bash ctunnel-offline/install.sh
```

The bundled installer verifies SHA256SUMS locally. If unzip is unavailable, extract the matching tar.gz release asset with tar. Install required system utilities before disconnecting the host.

## Operator reference

<details>
<summary>Requirements</summary>

- Linux with systemd: Ubuntu 20.04+, Debian 11+ or similar
- `amd64`, `arm64` or `armv7` (32-bit ARM)
- Root access
- A public IP on each server, plus the tunnel protocol or UDP port allowed by the provider

`install.sh` installs `iproute2`, `iptables` and `curl` if they are missing. WireGuard tunnels also need `wireguard-tools`.

</details>

<details>
<summary>Choosing a method</summary>

| Situation | Recommended |
|---|---|
| GRE / IPIP not filtered | `gre`, `6to4`, `ipip`: kernel speed, lowest CPU |
| Raw IP protocols filtered | `dtls-1.3`, `quic-v1`, `wireguard`, or `gre` with a FOU port |
| Lossy or unstable route | `rudp-fec`, or `udpmux` for port forwarding |
| GRE / IPIP filtered, plain UDP passes, no encryption needed | `bareudp` |
| Video calls pass while other UDP is shaped | `stun-turn` |
| IPsec VPN traffic passes | `esp-udp` |
| UDP 2152 (mobile core) left alone | `gtp-u` |
| UDP blocked, TCP open | `faketcp` |
| Only ping gets through | `icmp` |
| Encryption at kernel speed | `xfrm-ipsec`, `wireguard` |
| MikroTik on the other side | `gre`, `ipip`, `eoip`, `vxlan`, `wireguard` |

Not sure? Run **0) Connection Test** on the Iran server first (it prints a `ctunnel-test://` link), then on the kharej server paste the link. A live table shows each method being tested. You get every method marked `ok`, `unstable` or `blocked`, the speed of every working method, the path MTU, the TCP speed and a recommended method with its MTU:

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

During the test the Iran server needs UDP 7712, TCP 7711 and IP protocols 4, 41, 47, 50, 97 and 115 open.

### Reverse mode

In REVERSE mode the kharej server dials in and the iran server only listens, so iran never opens a connection to a foreign IP.

| Layer | How it travels | Best for |
|---|---|---|
| UDP-Crypt (`rev+dtls-1.3`, `rev+quic-v1`…) | kharej sends UDP to iran, same packets as DIRECT | lossy or high-latency links |
| WireGuard (`rev+wireguard`) | kharej is the WireGuard client | MikroTik and standard clients |
| Kernel L3/L2 (`frp+gre`, `frp+vxlan`…) | parallel TCP streams with optional TLS stream encryption | clean links where only TCP gets through |
| Layer 4 (`tcp`, `tcpmux`, `pck`, `ws`, `wsmux`, `wss`, `wssmux`, `udp`, `udpmux`) | native L4 port forwarding: each user connection or UDP flow has its own stream, no tunnel IP | TCP services (VLESS, Trojan…) without TCP-in-TCP, links that pass only WebSocket or TLS, and lossy links (`udp`, `udpmux`) |
| Dedicated Gaming (`game-udp`, `game-fec`, `game-dup`, `game-kcp`) | ultra-low-overhead UDP with DSCP EF, 0-RTT XOR-FEC, dual-send small packets, or 5ms KCP L4 | competitive online gaming (lowest ping vs. packet-loss resilience, Direct & Reverse) |

Every inner connection stays on one TCP stream, so it is never reordered, and each stream has its own queue. In our test this roughly doubled the speed of the TCP carrier compared with 0.1.5 (about 390 → 690 Mbit/s on an 800 Mbit/s link). The Connection Test measures every reverse option too: a `rev+` row for each UDP method and independent `frp+METHOD` rows with fresh TCP streams, method-specific payloads, verified echoes and separate speeds for every supported FRP-style option. These are carrier/encapsulation shape tests, not kernel tunnel integration tests. Best Settings names the fastest reverse option.

### Stealth methods

Four layer-3 tunnels encrypted with AES-256-GCM (a key per direction, random padding) whose packets do not travel as plain UDP. They work in DIRECT mode (Iran dials first) and in REVERSE mode (Kharej dials first).

| Method | Between the servers | Use when |
|---|---|---|
| `faketcp` | TLS records inside TCP segments built by hand and read through a packet socket (`pck` carrier). Middleboxes see one TCP connection with consistent sequence numbers; nothing is retransmitted inside it, so there is no TCP-in-TCP and the tunnel runs at UDP speed | UDP is blocked or shaped and TCP is not |
| `icmp` | ICMP echo: requests one way, replies the other, with an identifier from the secret. The answering server's kernel would reply to each request itself; an iptables rule drops those replies and keeps the tunnel's own | only ping gets through |
| `stealth-tcp` | Multi-stream AES-256-GCM TCP carrier with 5-tuple flow pinning and BBR pacing. The default wire format uses TLS-style record headers. Stream encryption uses TLS 1.3 | TCP passes and you want a clean multi-stream encrypted L3 TUN |
| `stealth-ws` | Multi-stream AES-256-GCM WebSocket carrier with a secret SHA-256 URL path (`404` on unauthorized probes) and optional custom `Host` / SNI | HTTP/WebSocket is available on the path |

`faketcp` and `icmp` need root and iptables, as `pck` does. `icmp` has no port. The connection test pings the Iran server with tunnel-sized echo requests for `icmp`, and gives `faketcp` the result of the `pck` carrier it rides on.

### New look-alikes and BareUDP

`stun-turn`, `gtp-u` and `esp-udp` are UDP-Crypt methods: the same encryption and padding, with the header of TURN ChannelData (WebRTC call relays), GTP-U G-PDU (the mobile core's user plane) or ESP in UDP (IPsec VPNs behind NAT). The first tunnel of each takes the real protocol's port, 3478, 2152 or 4500, when it is free; later ones take a port from the usual range. As with the other UDP-Crypt methods, only the header looks like the protocol; a filter that follows the whole exchange can tell them apart.

`bareudp` is a kernel tunnel that puts IPv4 packets straight into UDP, with no header and no encryption, for links where GRE and IPIP are filtered and plain UDP passes. It needs Linux 5.7 or later with the `bareudp` module and takes port 6635 when it is free. A bareudp device takes UDP from any address, so an iptables rule lets only the other server reach its port.

### Layer-4 reverse tunnels

The Reverse-L4 engine listens on the tunnel port and on every forwarded port (TCP and UDP) on the Iran server. The Kharej server dials out to the tunnel port and sends each user connection to the target port on its own `127.0.0.1`. There is no tunnel interface or tunnel IP, so the tunnel benchmark does not apply to them. Failover does, to another layer-4 method: a tunnel is up while the Kharej server holds a connection to the Iran server. The connection test starts a real tunnel of each method on the Iran server's layer-4 test port (TCP and UDP 7714 from the terminal menu, or the next free port if it is taken; the menu prints the ports to open) and measures through it.

| Method | Between the servers |
|---|---|
| `tcp` | one TCP connection per user connection, from a pool of 16 the Kharej server keeps open |
| `tcpmux` | smux streams over 4 TCP connections |
| `pck` | smux streams over KCP inside TCP segments built by hand through a packet socket (no kernel TCP state on either side); AES-encrypted |
| `ws` | as `tcp`, each connection a WebSocket |
| `wsmux` | as `tcpmux`, over WebSockets |
| `wss` | as `ws`, inside TLS |
| `wssmux` | as `wsmux`, inside TLS |
| `udp` | one KCP session over UDP per user connection, from a pool of 16; AES-encrypted. KCP resends lost packets itself, so a lossy link costs less than with TCP |
| `udpmux` | smux streams over 2 KCP sessions over UDP; AES-encrypted |
| `quic-datagram` | TCP streams and unreliable UDP datagrams over pinned TLS 1.3, with optional adaptive FEC |

Both servers prove they know the tunnel secret when each connection opens. With stream encryption off, `tcp`, `tcpmux`, `ws`, and `wsmux` carry user data in plaintext. `udp` and `udpmux` need the tunnel port open for UDP on the Iran server. The WebSocket methods take an optional Host / SNI.

#### End-to-end stream encryption

Enable **Stream encryption** in the CLI or panel for TCP, WS, WSS, their mux variants, or a TCP/WS TUN carrier. It is off by default. Enable it on both peers. Start on the listener when possible (Iran in reverse mode, Kharej in direct mode) and import its setup link on the dialer. If you create the dialer first, it waits for the listener’s return link. Exchange setup links over a trusted channel. They contain the tunnel token and the public listener fingerprint.

C-Tunnel stores the listener’s private identity in `/etc/ctunnel/transport-identity.pem`. Back up that file privately to keep the same fingerprint when moving the listener. If the identity changes, import the new listener link on the dialer.

Protected TCP uses TLS 1.3 and can split a bounded set of early writes into smaller chunks. **Early TCP chunk variation** uses the existing `stream_padding` setting to vary chunk sizes without adding padding bytes. A value of `0` disables early chunking. The TLS protocol and protected framing stay compatible with earlier TLS-enabled builds.

Protected WS and WSS complete the usual HTTP Upgrade, then exchange ephemeral X25519 public keys. The C-Tunnel listener proves its pinned identity before the dialer proves knowledge of the tunnel token. Application records use ChaCha20-Poly1305. **Encrypted padding** optionally adds up to the configured number of padding bytes inside these frames. Upgrade both peers to `v2.2.0` together for protected WS/WSS. Connections with stream encryption disabled continue to use the previous wire format.

For WSS through a terminating reverse proxy, set **WSS reverse proxy** to its DNS name and optional TCP port (default `443`). Configure the proxy to serve WSS with a trusted certificate and forward the WebSocket Upgrade at `/stream` to the listener over WS. The WebSocket protection authenticates the C-Tunnel listener through its public fingerprint, even when the proxy terminates outer TLS. Direct WSS also verifies the listener’s TLS certificate against the fingerprint.

**Optional handshake jitter** defaults to `0` ms and can add latency when enabled. Packet timing, volume, and outer protocol metadata can still be observed.

Previous release results between two network namespaces on 2 CPUs (iperf3, one TCP flow through a forwarded port): `tcp` about 12.7 Gbps, `ws` 10.8, `tcpmux` 7.6, `wsmux` 6.9, `wss` 6.6, `wssmux` 4.4 and `pck` 0.8 Gbps.

Previous release results on a simulated long path (500 Mbit/s, 100 ms round trip, 0.3% loss each way, iperf3, one flow): `tcp`, `ws` and `wss` about 425 Mbit/s, `tcpmux` 373, `wsmux` 397, `wssmux` 359, `pck` 185, `udp` 188 and `udpmux` 188 (about 300 with four flows). In those tests, `udp`, `udpmux` and `pck` ran 1.6 to 2.5 times faster between namespaces, about 25% faster at 50 ms and 10-20% faster at 150 ms. The layer-3 methods on the same path, upload: `faketcp` 370, `icmp` 377, `stun-turn` 323, `gtp-u` 311 and `esp-udp` 307 Mbit/s, against 317 for `quic-v1`.

#### QUIC DATAGRAM

Choose **QUIC** in the CLI or panel, use the listener setup link, and allow UDP on the tunnel's network port. TCP forwards use QUIC streams and UDP forwards preserve datagram boundaries. The MTU check reports a recommended limit for the path. Packets that exceed the datagram budget are dropped. Both peers must agree on adaptive FEC and wire settings. The generic Connection Test uses unpaired probes, so test QUIC DATAGRAM with a configured tunnel.

</details>

<details>
<summary>All methods</summary>

<details>
<summary><b>L3 kernel</b>: 16 methods</summary>

| Method | Description |
|---|---|
| `gre` | GRE (IP protocol 47), optional FOU and parallel lanes |
| `ipip` | IPv4-in-IPv4 (protocol 4), optional FOU |
| `6to4` | SIT carrier with IPIP6 inside |
| `6to4-gre` | SIT carrier with IP6GRE inside |
| `sit` | IPv6-in-IPv4; carries IPv6 only |
| `ip6gre` | GRE over an IPv6 underlay |
| `ipip6` | IPv4 over an IPv6 underlay |
| `ip6ip6` | IPv6 over IPv6; carries IPv6 only |
| `wireguard` | Kernel WireGuard; keys are derived from the setup link |
| `xfrm-ipsec` | GRE encrypted with kernel IPsec ESP (AES-GCM-256) |
| `fou-gre` | GRE inside UDP |
| `gue-ipip` | IPIP inside GUE/UDP |
| `ecmp-lanes` | 2 to 8 parallel keyed GRE tunnels with ECMP |
| `bareudp` | IPv4 straight inside UDP (6635), no header; Linux 5.7+ |
| `xgre` | eXtended multi-lane keyed GRE (`ignore-df`, FOU-ready, MikroTik) |
| `xgre-ip` | IPIP inside a multi-lane keyed `xGRE` carrier |

</details>

<details>
<summary><b>L2</b>: 7 methods</summary>

| Method | Description |
|---|---|
| `eoip` | MikroTik EoIP over raw GRE, compatible with RouterOS |
| `gretap` | Ethernet over GRE |
| `ip6gretap` | Ethernet over IPv6 GRE |
| `vxlan` | Ethernet over UDP (4789) |
| `geneve` | Ethernet over UDP (6081) |
| `l2tpv3` | Static L2TPv3 pseudowire over IP or UDP |
| `etherip` | EtherIP, RFC 3378 (protocol 97) |

</details>

<details>
<summary><b>UDP-Crypt</b>: 11 methods, AES-256-GCM</summary>

| Method | Packets look like |
|---|---|
| `dtls-1.3` | DTLS application data records |
| `quic-v1` | QUIC short-header packets |
| `srtp-direct` | RTP / SRTP media |
| `wg-stealth` | Random per-key header, with a junk burst at start |
| `rudp-fec` | Grouped datagrams with 2+1 XOR parity |
| `dnscrypt-udp` | DNS responses |
| `ntp-direct` | NTPv4 server packets |
| `openvpn-dco` | OpenVPN `P_DATA_V2` |
| `stun-turn` | TURN ChannelData, as WebRTC call relays send (3478) |
| `gtp-u` | GTP-U G-PDU, the mobile core's user plane (2152) |
| `esp-udp` | IPsec ESP in UDP, as NAT-T sends it (4500) |

</details>

<details>
<summary><b>Stealth</b>: 4 methods, AES-256-GCM</summary>

| Method | Packets travel as |
|---|---|
| `faketcp` | TLS records in hand-built TCP segments (no TCP state, no retransmission) |
| `icmp` | ICMP echo requests and replies |
| `stealth-tcp` | Multi-stream encrypted TCP over TUN with optional TLS 1.3 |
| `stealth-ws` | Multi-stream encrypted WebSocket with secret path &amp; optional Host/SNI |

</details>

<details>
<summary><b>Layer-4 (Direct &amp; Reverse)</b>: 10 methods, port forwarding</summary>

| Method | Description |
|---|---|
| `tcp` | TCP, a pooled connection per user connection (kernel `splice`) |
| `tcpmux` | TCP + MUX (`smux` v2 streams over parallel TCP connections) |
| `pck` | TCP + PCK: KCP in hand-built TCP segments, raw socket, AES |
| `ws` | WebSocket |
| `wsmux` | WebSocket + MUX |
| `wss` | WebSocket in TLS |
| `wssmux` | WebSocket in TLS + MUX |
| `udp` | UDP: a KCP session per user connection, AES |
| `udpmux` | UDP + MUX: streams over parallel KCP sessions, AES |
| `quic-datagram` | QUIC with pinned TLS 1.3, stream and datagram forwarding, and Reno or BBR |

</details>

<details>
<summary><b>Dedicated Gaming (Direct &amp; Reverse)</b>: 5 methods</summary>

| Method | Best for |
|---|---|
| `game-udp` | Lowest possible ping &amp; minimal jitter (`DSCP EF`, `SO_PRIORITY 6`, no head-of-line blocking) |
| `game-fec` | 0-RTT XOR-FEC packet-loss recovery without retransmission delay |
| `game-dup` | Dual-send redundancy for small latency-critical game packets (`&lt;= 320 B`) |
| `game-kcp` | Tuned `5 ms` nodelay KCP Layer-4 port forwarding for unstable routes |
| `game-dtls` | Anti-DPI DTLS 1.3-shaped AES-256-GCM UDP with Gaming QoS (auto-migrates `dtls-1.3`) |

</details>

</details>

<details>
<summary>Command line</summary>

| Command | Description |
|---|---|
| `ctunnel` | Interactive menu |
| `ctunnel status` | Tunnels with state and traffic |
| `ctunnel up\|restart\|down NAME` | Control one tunnel |
| `ctunnel set-peer NAME NEW_IP` | Change peer IP in place (`-all OLD NEW` updates all matching tunnels) |
| `ctunnel set-profile NAME auto\|eco\|turbo\|hyper` | Switch performance profile and restart |
| `ctunnel link NAME` | Setup link, one-line install command, and MikroTik commands for the other side |
| `ctunnel apply-link 'ctunnel://…'` | Create and start a tunnel from a link |
| `ctunnel conntest-server` | Iran side of the connection test, prints a link |
| `ctunnel conntest 'ctunnel-test://…'` | Kharej side: which methods pass, speed, recommendation |
| `ctunnel conntest -new 'ctunnel-test://…'` | Only the methods new in 2.0; `-only udp,udpmux` for any list |
| `ctunnel linktest HOST` | Latency, loss and throughput to HOST, e.g. a tunnel IP |
| `ctunnel speedtest-server` | Responder for `linktest` (TCP 7711) |
| `ctunnel optimize` | BBR + fq, 64 MB socket buffers, IP forwarding |
| `ctunnel restart-all` | Restart every tunnel (Manage → Auto Refresh runs this from cron) |
| `ctunnel proxy-serve` | The built-in SOCKS5/HTTP proxy (Manage → Built-in Proxy sets it up) |
| `ctunnel agent` | Failover and the tunnel benchmark responder (`ctunnel-agent.service` runs it) |
| `ctunnel panel` | Run the web panel in the foreground |
| `ctunnel catalog` | List all methods |
| `ctunnel --version` | Show the version |

</details>

<details>
<summary>Files and services</summary>

| Path | Purpose |
|---|---|
| `/etc/ctunnel/state.json` | Tunnels, panel port and login code |
| `/etc/ctunnel/panel.json` | Persisted panel base path, domain and certificate paths |
| `/etc/ctunnel/proxy.json` | Settings and credentials for the built-in proxy |
| `/etc/ctunnel/transport-identity.pem` | Persistent listener identity for protected transports |
| `/etc/ctunnel/tunnels/NAME.env` | Settings of one tunnel |
| `/usr/local/lib/ctunnel/ctunnel-kernel` | Builds interfaces, port forwards and IPsec |
| `ctunnel@NAME.service` | Kernel tunnels |
| `ctunnel-engine@NAME.service` | UDP-Crypt, EoIP and EtherIP |
| `ctunnel-panel.service` | Web panel |
| `ctunnel-proxy.service` | Built-in SOCKS5 and HTTP proxy |
| `ctunnel-agent.service` | Failover and the tunnel benchmark responder (TCP 7719 on the tunnel IPs) |
| `/etc/ctunnel/failover/NAME` | Selected alternate path or backup method |
| `/etc/ctunnel/telegram.json` | Telegram alert settings (bot token, chat ID, alerts) |
| `/var/log/ctunnel-update.log` | Log of the last update started from the panel |

Logs:

```bash
journalctl -u ctunnel@t1 -u ctunnel-engine@t1 -n 50
```

</details>

<details>
<summary>Troubleshooting</summary>

| Symptom | Cause and fix |
|---|---|
| State `failed` | Read the log above. Usually a missing kernel module (`modprobe ip_gre`) or a protocol blocked by the provider. |
| State `up`, no traffic | The other side is not configured, or a firewall drops the tunnel. Open the UDP port for UDP-Crypt and WireGuard, or protocol 47 for GRE. |
| UDP-Crypt drops packets after a restart | Both servers need roughly correct time (NTP), because sequence numbers start from the clock. |
| Forwarded port does not answer | The service on the kharej server must listen on `0.0.0.0` or on the tunnel IP. |
| `sit` / `ip6ip6` cannot forward ports | These carry IPv6 only. Use `6to4` instead. |

</details>

<details>
<summary>Building from source</summary>

Building C-Tunnel v2.2.1 from source requires Go 1.26.2 or later.

```bash
git clone https://github.com/CIAUB/C-Tunnel.git
cd C-Tunnel
go test ./...
sudo bash install.sh                  # build and install from this checkout
bash scripts/build-release.sh 2.2.1   # release assets and SHA256SUMS in dist/
```

**Publishing a release:** set the version in `pkg/version/version.go`, commit, then push a tag
(`git tag v0.1.1 && git push origin v0.1.1`). GitHub Actions runs the tests, builds all assets with
`SHA256SUMS` and publishes the release; the install command picks it up immediately.
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains how the pieces fit together.

> The UDP-Crypt methods make packets look like DTLS, QUIC, RTP and the others to simple filters. They are not full implementations of those protocols.

</details>

## License

C-Tunnel is free software under [AGPL-3.0](LICENSE). See [NOTICE](NOTICE) for the attribution and trademark terms.

The Manage menu (tunnels, status, health check, exit health, metrics, auto refresh, built-in proxy, file locations) is taken from BackPack:
**Based on BackPack by Amin Mohammadi (AminMGMT)** — https://github.com/AminMGMT/BackPack

Based on C-Tunnel by CIAUB

https://github.com/CIAUB/C-Tunnel

## Community

[Telegram](https://t.me/CiAUB_CH) · [GitHub Issues](https://github.com/CIAUB/C-Tunnel/issues) · [NOWPayments](https://nowpayments.io/embeds/donation-widget?api_key=8373139c-0aec-4e38-b34c-88dd005cfc1c)
