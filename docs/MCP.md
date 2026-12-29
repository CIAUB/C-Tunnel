# C-Tunnel MCP Server (`ctunnel mcp`)

C-Tunnel ships a native **Model Context Protocol (MCP)** server built directly into the `ctunnel` Go binary. It requires **zero external runtime dependencies** (no Python, Node.js, or sidecar wrapper) and exposes C-Tunnel inspection, diagnostics, transport testing, lifecycle management, Web Panel controls, Telegram Bot management, and backup/restore workflows to AI coding assistants and agents.

- **Protocol versions:** `2025-03-26` (default) and `2024-11-05`
- **Capabilities:** **19 tools**, **4 resources**, **3 prompts**
- **Transports:**
  - `stdio` (default) — NDJSON JSON-RPC 2.0 over `stdin`/`stdout` (6 MiB max message line; all logs are sent to `stderr` so `stdout` stays clean JSON-RPC).
  - `--http <host:port>` — Authenticated Streamable HTTP (`POST /mcp`, `GET /mcp` SSE keepalive stream, `DELETE /mcp`, and `GET /healthz`). Loopback-only by default and fail-closed without a Bearer token.

---

## CLI Flags

```text
ctunnel mcp [flags]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--http <host:port>` | `""` (`stdio`) | Serve Streamable HTTP on `host:port` instead of `stdio` (loopback only unless `--allow-remote` is set). |
| `--token <secret>` | `""` | Bearer token required for `--http` mode (falls back to `CTUNNEL_MCP_TOKEN` environment variable). |
| `--allow-remote` | `false` | Allow binding `--http` to a non-loopback address (requires `--token` / `CTUNNEL_MCP_TOKEN` of at least 16 characters). |
| `--read-only` | `false` | Disable all mutating tools and credential-minting / side-effect actions. |
| `--store <dir>` | `/etc/ctunnel` | C-Tunnel state directory (validated against path traversal). |

### Quick Start Examples

**Local `stdio` (default):**

```bash
sudo ctunnel mcp
```

**Read-only `stdio` (safe audit / diagnostics mode):**

```bash
sudo ctunnel mcp --read-only
```

**Local Streamable HTTP (loopback with Bearer auth):**

```bash
export CTUNNEL_MCP_TOKEN="$(openssl rand -hex 24)"
sudo -E ctunnel mcp --http 127.0.0.1:8765
```

Verify the HTTP server health endpoint:

```bash
curl -fsS http://127.0.0.1:8765/healthz
# {"ok":true,"protocol":"mcp"}
```

---

## Client Configurations

Choose **`stdio`** when running locally on the server or over SSH (`ssh root@<server> ctunnel mcp`), or **`http`** when connecting to a running `ctunnel mcp --http 127.0.0.1:8765` instance (or an SSH local port forward `ssh -L 8765:127.0.0.1:8765 root@<server>`).

> **Tip:** Replace `ctunnel` with `/usr/local/bin/ctunnel` if your GUI client does not inherit `/usr/local/bin` in `PATH`. Add `"--read-only"` to `args` if you want strictly non-mutating access.

### 1. Claude Code

**CLI (`stdio` over SSH):**

```bash
claude mcp add ctunnel -- ssh root@YOUR_SERVER_IP ctunnel mcp
```

**CLI (local `--http`):**

```bash
claude mcp add --transport http ctunnel http://127.0.0.1:8765/mcp \
  --header "Authorization: Bearer YOUR_CTUNNEL_MCP_TOKEN"
```

**Project `.mcp.json` (`stdio` over SSH + local `--http` examples):**

```json
{
  "mcpServers": {
    "ctunnel": {
      "command": "ssh",
      "args": ["root@YOUR_SERVER_IP", "ctunnel", "mcp"]
    }
  }
}
```

```json
{
  "mcpServers": {
    "ctunnel-http": {
      "type": "http",
      "url": "http://127.0.0.1:8765/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_CTUNNEL_MCP_TOKEN"
      }
    }
  }
}
```

### 2. Codex

Edit `~/.codex/config.toml`:

**`stdio` (local or over SSH):**

```toml
[mcp_servers.ctunnel]
command = "ssh"
args = ["root@YOUR_SERVER_IP", "ctunnel", "mcp"]
```

*(For local execution directly on the server, set `command = "ctunnel"` and `args = ["mcp"]`.)*

**Local `--http`:**

```toml
[mcp_servers.ctunnel]
url = "http://127.0.0.1:8765/mcp"
bearer_token_env_var = "CTUNNEL_MCP_TOKEN"
```

### 3. Cursor

Edit `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global):

**`stdio` (local or over SSH):**

```json
{
  "mcpServers": {
    "ctunnel": {
      "command": "ssh",
      "args": ["root@YOUR_SERVER_IP", "ctunnel", "mcp"]
    }
  }
}
```

**Local `--http`:**

```json
{
  "mcpServers": {
    "ctunnel": {
      "url": "http://127.0.0.1:8765/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_CTUNNEL_MCP_TOKEN"
      }
    }
  }
}
```

### 4. Antigravity

Edit `mcp_config.json` (for example `~/.gemini/antigravity/mcp_config.json`):

**`stdio` (local or over SSH):**

```json
{
  "mcpServers": {
    "ctunnel": {
      "command": "ssh",
      "args": ["root@YOUR_SERVER_IP", "ctunnel", "mcp"]
    }
  }
}
```

**Local `--http`:**

```json
{
  "mcpServers": {
    "ctunnel": {
      "serverUrl": "http://127.0.0.1:8765/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_CTUNNEL_MCP_TOKEN"
      }
    }
  }
}
```

---

## Tools Reference (19 Tools)

All tool arguments use strict JSON schema validation (unknown fields are rejected).

### Inspection & Diagnostics (Read-Only)

| Tool | Description | Key Arguments | Safety / Notes |
| --- | --- | --- | --- |
| `ctunnel_system_status` | C-Tunnel version, OS, CPU/RAM/disk/swap/load, host IPs, systemd states (`panel`, `agent`, `proxy`), and active tunnel counts. | None | Read-only. Reports whether server is in `--read-only` mode. |
| `ctunnel_traffic_stats` | Server-wide cumulative RX/TX bytes, per-tunnel live rates and quotas, and historical series. | `window` (`5m` \| `15m` \| `6h` \| `12h` \| `24h` \| `7d` \| `30d`, default `15m`) | Read-only. |
| `ctunnel_list_protocols` | List C-Tunnel's protocol catalog, Direct/Reverse support, ports, pinned TLS, and required parameters. | `include_legacy` (bool), `family` (string), `mode` (`all` \| `direct` \| `reverse`) | Read-only. |
| `ctunnel_list_tunnels` | List configured tunnels with redacted secrets and live runtime status. | `role` (`iran` \| `kharej`), `method` (string) | Read-only. Secrets replaced with `[REDACTED]` + `token_preview`. |
| `ctunnel_get_tunnel` | Inspect one tunnel's redacted config, live status, ping, active lanes, systemd state, quota, and effective `GOMEMLIMIT`. | `name` (required), `include_ping` (bool, default `true`) | Read-only. |
| `ctunnel_kernel_routes` | Inspect `ct-*` interfaces, GRE/multipath routes, `proto static` vs legacy `proto 77` status, and link health. | `name` (optional filter) | Read-only. |
| `ctunnel_service_logs` | Fetch bounded recent `journald` logs for an allowlisted unit. | `unit` (required: `panel`, `agent`, `proxy`, or tunnel name/unit), `lines` (`1`–`200`, default `50`) | Read-only. Output is scrubbed for tokens, PEM keys, Bearer headers, and setup links. |
| `ctunnel_check_update` | Non-destructive check for newer C-Tunnel releases on GitHub. | None | Read-only. |
| `ctunnel_connection_test` | Run C-Tunnel's end-to-end transport verification engine (TLS pin, handshake, auth, payload echo, optional speed). | `method`, `host`, `port`, `token` (min 16 chars) required; optional `sni`, `stream_tls`, `stream_pin`, `stream_edge`, `padding`, `timeout_ms` (`1000`–`30000`), `echo_count` (`1`–`20`), `echo_bytes` (`32`–`4096`), `echo_addr`, `echo_udp_addr`, `measure_speed`, `direct` | Non-mutating active probe; token is scrubbed from error output. |

### Setup Links & Backups

| Tool | Description | Key Arguments | Safety / Notes |
| --- | --- | --- | --- |
| `ctunnel_setup_link_generate` | Generate a compact `ctunnel://v1_` peer setup link for an existing tunnel. | `name` (required), `include_install_command` (bool), `include_mikrotik` (bool) | Non-mutating, **contains shared tunnel secret** — share only over a trusted channel. |
| `ctunnel_setup_link_parse` | Decode and inspect a `ctunnel://` setup link. | `link` (required), `include_secret` (bool, default `false`) | Read-only. Secret token is redacted unless `include_secret=true`. |
| `ctunnel_backup_export` | Return a redacted summary of a C-Tunnel backup archive, or write full backup JSON to disk. | `output_path` (optional safe path) | Reading summary is allowed in `--read-only`. Writing `output_path` uses mode `0600` and is **blocked** in `--read-only`. |
| `ctunnel_backup_restore` | Validate or restore a C-Tunnel backup archive (`ctunnel-backup` JSON). | `input_path` or `backup_json` (exactly one required), `overwrite` (bool), `dry_run` (bool, default `true`), `confirm` (bool, default `false`) | **Mutating** (blocked in `--read-only`). Defaults to `dry_run=true`; applying changes requires `dry_run=false` **and** `confirm=true`. |

### Tunnel Lifecycle & Configuration (Mutating)

| Tool | Description | Key Arguments | Safety / Notes |
| --- | --- | --- | --- |
| `ctunnel_create_tunnel` | Create a new Direct or Reverse tunnel across active methods (`atlas`, `helios`, `faketcp`, `xgre`, `wssmux`, `quic-datagram`, `game-*`, etc.). | `role`, `method`, `local_ip` required; optional `name`, `remote_ip`, `local_alternates`, `remote_alternates`, `port`, `mtu`, `profile`, `reverse`, `no_interface`, `ports`, `lanes`, `sni`, `token`, `stream_tls`, `stream_pin`, `stream_padding`, `stream_jitter_ms`, `stream_edge`, `quic_obfuscate`, `quic_congestion`, `fec_mode`, `send_real_client_ip`, `faketcp_handshake`, `faketcp_rst_guard`, `backup_method`, `backup_port`, `quota_gb`, `rate_mbps`, `padding`, `start` (default `true`), `dry_run` (default `false`) | **Mutating** (blocked in `--read-only`). Pass `dry_run=true` to validate and preview the plan without writing state or starting services. |
| `ctunnel_update_tunnel` | Modify an existing tunnel's endpoints, ports, profile, lanes, TLS/SNI, or transport options. | `name` (required) + any fields to patch; `restart` (default `true`), `dry_run` (default `false`) | **Mutating** (blocked in `--read-only`). Pass `dry_run=true` to preview changes without saving. |
| `ctunnel_tunnel_action` | Run a systemd lifecycle action on a tunnel service. | `name` (required), `action` required (`start` \| `stop` \| `restart` \| `enable` \| `disable`) | **Mutating** (blocked in `--read-only`). |
| `ctunnel_delete_tunnel` | Permanently stop, tear down, and delete a tunnel. | `name` (required), `confirm` (required bool) | **Mutating** (blocked in `--read-only`). Refuses unless `confirm=true`. |

### Web Panel & Telegram Bot

| Tool | Description | Key Arguments | Safety / Notes |
| --- | --- | --- | --- |
| `ctunnel_panel_manage` | Inspect or manage the C-Tunnel Web Panel. | `action` required (`status` \| `configure` \| `start` \| `stop` \| `restart` \| `temp_link`); optional `port`, `base_path`, `domain`, `allowed_ips`, `session_minutes`, `theme`, `lang`, `ttl_minutes` (`1`–`30`, default `30`) | `status` works in `--read-only`. All other actions (`configure`, `start`, `stop`, `restart`, `temp_link`) are **blocked** in `--read-only`. `temp_link` enforces max 30-minute expiry. |
| `ctunnel_telegram_bot` | Inspect, configure, restart, or health-check the Telegram bot. | `action` required (`status` \| `configure` \| `restart` \| `health_check`); optional `token`, `chat_id`, `admins`, `mini_app_url`, `auto_backup_hours`, `down`, `failover`, `restart`, `daily`, `daily_at`, `lang` (`fa` \| `en`), `remove`, `send_test` (default `false`) | `status` and `health_check` (`send_test=false`) work in `--read-only`. `configure`, `restart`, and `health_check` with `send_test=true` are **blocked** in `--read-only`. Secrets are redacted in responses. |

---

## Resources Reference (4 Resources)

| URI | Name | MIME Type | Description |
| --- | --- | --- | --- |
| `ctunnel://status` | System Status | `application/json` | Current C-Tunnel version, host resources, systemd services, `read_only` flag, and tunnel counts. |
| `ctunnel://tunnels` | Configured Tunnels | `application/json` | All configured tunnels with redacted secrets and live status. |
| `ctunnel://protocols` | Protocol Catalog | `application/json` | Active C-Tunnel protocols, capabilities, and required parameters. |
| `ctunnel://traffic/summary` | Traffic Summary | `application/json` | Cumulative RX/TX totals, per-tunnel live rates, and 15-minute traffic history. |

---

## Prompts Reference (3 Prompts)

| Prompt | Arguments | Description |
| --- | --- | --- |
| `diagnose_tunnel` | `name` (required) | Guided workflow inspecting `ctunnel_get_tunnel`, `ctunnel_kernel_routes` (`proto static` vs legacy `proto 77`), and `ctunnel_service_logs` to pinpoint local/firewall/peer/auth/MTU issues. |
| `setup_reverse_tunnel` | `method`, `iran_ip`, `kharej_ip` (all required) | Plans and validates a Reverse tunnel with `ctunnel_list_protocols`, `ctunnel_list_tunnels`, `ctunnel_create_tunnel(dry_run=true)`, and `ctunnel_setup_link_generate`. |
| `audit_server_resources` | None | Audits CPU, RAM, swap, disk, traffic quotas, effective `GOMEMLIMIT`, `ct-*` kernel routes, and available updates. |

---

## Security Model

1. **Loopback-Only & Fail-Closed HTTP Auth:**
   - `ctunnel mcp --http` refuses to start unless `--token` or `CTUNNEL_MCP_TOKEN` is non-empty.
   - Binding to non-loopback addresses is refused unless `--allow-remote` is passed **and** the Bearer token is at least **16 characters**.
   - Bearer tokens are verified in constant time (`subtle.ConstantTimeCompare`), HTTP POST bodies are capped at 1 MiB, and `GET /healthz` is the only unauthenticated route.
2. **Automatic Secret Redaction:**
   - Tunnel tokens are replaced with `[REDACTED]` plus a short non-reversible `token_preview` in `ctunnel_list_tunnels`, `ctunnel_get_tunnel`, `ctunnel_setup_link_parse` (by default), and `ctunnel://tunnels`.
   - Service logs and error messages are scrubbed for Telegram bot tokens, PEM private keys, Bearer headers, `ctunnel://` setup links, and secret key/value pairs.
3. **`--read-only` Mode:**
   - Disables all mutating tools (`ctunnel_create_tunnel`, `ctunnel_update_tunnel`, `ctunnel_tunnel_action`, `ctunnel_delete_tunnel`, `ctunnel_backup_restore`), panel mutations/token minting (`ctunnel_panel_manage` except `status`), Telegram mutations/test sends (`ctunnel_telegram_bot`), and disk backup writes (`ctunnel_backup_export` with `output_path`).
4. **Input & Destructive Action Guards:**
   - All inputs reject unknown JSON fields, validate tunnel/unit names and paths against traversal (`ValidateSafePath`), restrict `ctunnel_service_logs` to allowlisted C-Tunnel units, and require explicit `confirm=true` for `ctunnel_delete_tunnel` and `dry_run=false` + `confirm=true` for `ctunnel_backup_restore`.
