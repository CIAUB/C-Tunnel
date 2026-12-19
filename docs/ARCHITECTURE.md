# Architecture

```mermaid
flowchart LR
  subgraph ctunnel["ctunnel (Go CLI + panel)"]
    CLI[pkg/cli menu] --> T[pkg/tunnel]
    WEB[pkg/webpanel HTTPS] --> T
    CLI --> PX[pkg/localproxy]
    WEB --> PX
    T --> CAT[pkg/catalog: methods, state.json, links]
  end
  PX -- "reads and writes" --> PXCFG[/etc/ctunnel/proxy.json/]
  PX -- "systemctl" --> U3[ctunnel-proxy]
  U3 --> BACKEND[SOCKS5 or HTTP backend]
  T -- "writes" --> ENV[/etc/ctunnel/tunnels/NAME.env/]
  T -- "systemctl" --> U1[ctunnel@NAME]
  T -- "systemctl" --> U2[ctunnel-engine@NAME]
  U1 --> K[ctunnel-kernel up/down]
  U2 --> K
  U2 --> ENG[ctunnel-engine]
  K -- "reads" --> ENV
  ENG -- "reads" --> ENV
  K --> NL[ip link / ip xfrm / iptables / tc]
  ENG --> TUN[TUN/TAP device] & SOCK[UDP or raw IP socket]
```

## Packages

| Package | Role |
|---|---|
| `pkg/catalog` | method list, `TunnelConfig`, `state.json` store, `ctunnel://` links, RouterOS commands |
| `pkg/tunnel` | `Normalize` (validation + allocation of subnet, ports, keys), env files, systemd control, status |
| `pkg/crypto` | AES-256-GCM sealing with per-direction keys, clock-based sequence numbers, 2000-packet replay window |
| `pkg/dpi` | protocol headers for the UDP-Crypt methods, fixed and adaptive XOR FEC |
| `pkg/eoip` | MikroTik EoIP and EtherIP framing |
| `pkg/speedtest` | link test responder and client |
| `pkg/sysinfo` | CPU, memory, disk, network numbers for the panel |
| `pkg/webpanel` | HTTPS panel, session cookie + CSRF, login rate limit, tunnel start/stop/logs, backup/restore |
| `pkg/health` | health check shared by the CLI and the panel |
| `pkg/agent` | `ctunnel agent`: failover between a tunnel's two methods, benchmark responder on the tunnel IPs |
| `pkg/tunlisten` | listener lifecycle on loopback and local tunnel IPs |
| `pkg/localproxy` | node-local SOCKS5 (TCP and UDP) and HTTP/CONNECT. New configurations default to loopback. Older configurations without a scope retain loopback and local tunnel IP listeners |
| `pkg/l4` | direct and reverse Layer-4 handshake, connection pools, TCP, WS, WSS, KCP, and QUIC DATAGRAM |
| `pkg/streamtls` | persistent listener identity, pinned TLS 1.3, X25519 and ChaCha20-Poly1305 for protected WebSocket records |
| `pkg/pck` | hand-built TCP segments through a packet socket (BackPack's pck), for `pck` and `faketcp` |
| `cmd/ctunnel-engine` | userspace data plane: TUN ⇄ UDP (UDP-Crypt), TUN ⇄ pck (faketcp), TUN ⇄ ICMP echo (icmp), TAP ⇄ raw IP (EoIP, EtherIP), and the layer-4 tunnels |
| `scripts/ctunnel-kernel.sh` | builds and removes interfaces, MSS clamp, port forwards, IPsec |

## Tunnel selections

| Direction | Methods available for new tunnels |
|---|---|
| Direct, with a tunnel interface | `ipip`, `gre`, `xgre`, `wireguard`, `eoip`, `vxlan`, `stealth-tcp`, `stealth-ws` |
| Reverse | `ipip`, `gre`, `xgre`, `stealth-tcp`, `stealth-ws`, `tcp`, `tcpmux`, `ws`, `wsmux`, `wss`, `wssmux`, `udp`, `quic-datagram` |
| **C-Tunnel Originals / Core Engines** (Reverse) | `atlas`, `helios` |
| **C-Tunnel Originals / Gaming** (Direct and Reverse) | `game-udp`, `game-fec`, `game-dup` |

The two Originals submenus are a presentation choice. Gaming retains its existing interface and forwarding options. Both Core Engines authenticate the peer over pinned TLS 1.3 and check the tunnel token.

- **Atlas** multiplexes streams on a TLS control connection and a validated UDP path. The listener uses the same port number for both. Byte ranges without delivery receipts can be repaired over TLS. Expired UDP datagrams are discarded.
- **Helios** sends a four-byte version header and opens smux v2 streams over that single TCP connection. UDP forwards use length-prefixed messages. This works with TCP alone, but retransmission of a lost TCP segment can stall unrelated flows.

Retired methods keep their catalog IDs for saved configurations and backup restore.
Existing Legacy Direct L4 tunnels retain their connection direction when restored.
The restore result warns when it restores one of these tunnels.

## Telegram agent recovery

`ctunnel-agent.service` runs the bot. Use one polling agent per token. On boot the agent reads the saved settings before polling. Changing tokens cancels the previous long poll and resets the update cursor. Transient errors trigger retries with increasing delays. Persistent HTTP 409 errors indicate a competing poller or an active webhook. Stop the competing instance or remove the webhook if polling is intended. Check `journalctl -u ctunnel-agent.service -b` for service startup errors.

The installer verifies the offline files, stops the old agent, replaces the files, reloads systemd and restarts the agent before restarting the engines.

## One iran, many kharej

`tunnel.Normalize` gives each tunnel on a server a unique index `N`, and from it the
`10.77.N.0/30` subnet, `fd77:N::/64` carrier addresses, default UDP port (`24000+N`,
`51820+N` for WireGuard), VNI and L2TP/EoIP IDs. It rejects a second tunnel that would
reuse a subnet, an exclusive UDP port or a forwarded port. The setup link carries the same
values to the kharej side, mirrored.

Port forwards are iptables rules tagged `ctunnel:NAME`; `ctunnel-kernel down NAME`
removes exactly those, so stopping one tunnel never touches another.

## UDP-Crypt packet

```
[protocol header][8B seq ^ mask][AES-GCM( padLen | padding | IP packet )][16B tag]
```

Each direction (`iran>kharej`, `kharej>iran`) has its own key. The engine follows the
peer's address after any authenticated packet and sends an empty keepalive every 10 s,
so either side may be behind NAT.

The Stealth methods seal packets the same way and differ in the carrier
(`cmd/ctunnel-engine/carrier*.go`): `faketcp` puts a TLS record header in front and sends
through `pkg/pck`; `icmp` fills an 8-byte echo header, the listener replying with the
peer's identifier and latest sequence while an iptables rule (mark + `u32` on the
identifier) drops the kernel's own replies. The side that sends first is Iran in
DIRECT mode and Kharej in REVERSE mode; the other learns it from what arrives.

## Protected forwarding and the built-in proxy

The CLI and panel set up transport identities and settings through `pkg/tunnel`. A protected L4 tunnel requires an authenticated carrier before it handles forwarded connections. On the Kharej server, a forwarded port can lead to the loopback proxy. TUN port forwarding can lead to the same proxy on a local tunnel IP when that listening scope is selected.

The proxy service reads `/etc/ctunnel/proxy.json`. Its optional user credentials control access separately from the token that authenticates tunnel peers. The panel view returns the bind scope and whether credentials are configured.
