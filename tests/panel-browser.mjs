import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile, mkdir } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const preview = process.argv.includes('--preview');
const versionSource = await readFile(new URL('../pkg/version/version.go', import.meta.url), 'utf8');
const version = versionSource.match(/^var Version\s*=\s*"((\d+)\.(\d+)\.(\d+)(?:[-+][A-Za-z0-9.-]+)?)"/m);
assert.ok(version, 'Expected a semantic version in pkg/version/version.go');
const [, displayVersion, major, minor, patch] = version;
const fixtureNextVersion = `v${major}.${minor}.${Number(patch) + 1}`;
const i18nSource = await readFile(new URL('../pkg/webpanel/i18n.js', import.meta.url), 'utf8');
const sourceHTML = (await readFile(new URL('../pkg/webpanel/index.html', import.meta.url), 'utf8'))
 .replaceAll('{{PANEL_VERSION}}', displayVersion)
 .replace('/*{{PANEL_I18N}}*/', () => i18nSource);
const html = preview ? sourceHTML
 .replace('<div class="workspace">', '<p class="hint" role="note">Local demo · Sample data</p><div class="workspace">')
 .replace('Enter the login code shown in the CLI under Web Panel.', 'Local demo · Sample data. Sign in with the code local-browser-fixture.')
 .replace('id="btn-check-update" class="btn" type="button">Check for update', 'id="btn-check-update" class="btn" type="button" disabled>Offline demo')
 : sourceHTML;
const hash = tag => "'sha256-" + createHash('sha256').update(html.split(`<${tag}>`)[1].split(`</${tag}>`)[0].replace(/\r\n?/g, '\n')).digest('base64') + "'";
const fixtureCode = 'local-browser-fixture';
const assetsDir = process.env.CTUNNEL_PREVIEW_ASSETS || fileURLToPath(new URL('../assets/', import.meta.url));
const manifest = JSON.parse(await readFile(resolve(assetsDir, 'sponsor.json'), 'utf8'));
const [sponsorLink, sponsorLabel] = (await readFile(resolve(assetsDir, 'sponlink.txt'), 'utf8')).trim().split(/\r?\n/);
const sponsorItems = await Promise.all([
 ['sponsor.png', 'image/png', 'image'],
 ['sponsor_promo.mp4', 'video/mp4', 'video']
].filter(([name]) => manifest.media?.includes(name)).map(async ([name, mime, kind]) => {
 const bytes = await readFile(resolve(assetsDir, name));
 const v = createHash('sha256').update(bytes).digest('hex');
 return { bytes, info: { name, mime, kind, v } };
}));
function serveSponsor(req, res, url, send) {
 const query = url.searchParams;
 if (url.pathname === '/api/sponsor') {
  const prefer = query.get('prefer'), exclude = query.get('exclude');
  const pick = sponsorItems.find(({ info }) => info.v !== exclude && (!prefer || info.kind === prefer)) || sponsorItems[0];
  send(200, pick ? { ...pick.info, present: true, count: sponsorItems.length, title: manifest.title, link: sponsorLink, button_text: sponsorLabel } : {});
  return;
 }
 const item = sponsorItems.find(({ info }) => info.v === query.get('v'));
 if (!item) { send(404, {}); return; }
 const headers = { 'Content-Type': item.info.mime, 'X-Content-Type-Options': 'nosniff', 'Accept-Ranges': 'bytes' };
 const range = req.headers.range?.match(/^bytes=(\d+)-(\d*)$/);
 if (range) {
  const start = Number(range[1]), end = range[2] ? Math.min(Number(range[2]), item.bytes.length - 1) : item.bytes.length - 1;
  if (start > end) { res.writeHead(416, { 'Content-Range': 'bytes */' + item.bytes.length }); res.end(); return; }
  res.writeHead(206, { ...headers, 'Content-Length': end - start + 1, 'Content-Range': 'bytes ' + start + '-' + end + '/' + item.bytes.length });
  res.end(item.bytes.subarray(start, end + 1)); return;
 }
 res.writeHead(200, { ...headers, 'Content-Length': item.bytes.length }); res.end(item.bytes);
}
let state;
function reset() { state = { path: '/panel-browser-test', tunnels: [], createCalls: 0, deployCalls: 0, restartCalls: 0, updateCalls: 0, stopCalls: 0, startCalls: 0, restoreCalls: 0, failStart: false, awaitPeer: false, lastCreate: null, lastUpdate: null, lastRestore: null, listener: false, jobStarted: false }; }
reset();
const config = () => ({ base_path: state.path, domain: '', cert_file: '', key_file: '' });
function series(rx, tx, index = 0) {
 const history = (rate, phase) => Array.from({length: 60}, (_, i) => {
  if (i === 59) return rate;
  const wave = 0.64 + 0.21 * Math.sin(i * 0.29 + phase) + 0.13 * Math.cos(i * 0.63 - phase);
  return Number((rate * wave).toFixed(2));
 });
 return {rx_mbps: rx, tx_mbps: tx, rx_history: history(rx, index), tx_history: history(tx, index + 2)};
}
function telemetry() {
 const aggregate = {...series(0, 0), rx_total: 0, tx_total: 0};
 const tunnels = {};
 for (const [index, t] of state.tunnels.entries()) {
  const up = t.state === 'up';
  const metrics = series(up ? [48.6, 12.8, 3.1][index % 3] : 0, up ? [9.4, 32.5, 1.7][index % 3] : 0, index);
  const rtt = index % 2 ? 38 : 17;
  tunnels[t.name] = {...metrics, rate_valid: true, ping_ok: up, rtt_ms: up ? rtt : 0, jitter_ms: up && index ? 0.9 + index : 0, loss_pct: 0,
   rtt_history: up ? Array.from({length: 60}, (_, i) => rtt + Math.sin(i / 4)) : []};
  for (const dir of ['rx', 'tx']) {
   aggregate[dir + '_mbps'] += metrics[dir + '_mbps'];
   aggregate[dir + '_total'] += t.status[dir + '_bytes'];
   metrics[dir + '_history'].forEach((v,i) => aggregate[dir + '_history'][i] += v);
  }
 }
 const end = Math.floor(Date.now() / 4000) * 4000;
 aggregate.sample_times_ms = Array.from({ length: 60 }, (_, i) => end - (59 - i) * 4000);
 aggregate.rate_valid = true;
 return {sample_seconds: 4, aggregate: {...aggregate, ...state.trafficFixture}, tunnels};
}
const recordedTraffic = () => state.tunnels.reduce((sum, t) =>
 sum + BigInt(t.status?.rx_bytes || 0) + BigInt(t.status?.tx_bytes || 0), 0n).toString();
const totalTraffic = () => ({
 recorded_bytes: recordedTraffic(),
 rx_bytes: state.tunnels.reduce((sum, t) => sum + (t.status?.rx_bytes || 0), 0),
 tx_bytes: state.tunnels.reduce((sum, t) => sum + (t.status?.tx_bytes || 0), 0),
});
function hostRates() {
 if (!preview) return { rx_rate: 7864320, tx_rate: 4194304 };
 const tick = Math.floor(Date.now() / 4000);
 const sample = (base, phase) => Math.round(base * (1 + .32 * Math.sin(tick * .52 + phase) + .18 * Math.cos(tick * 1.2 - phase)));
 return { rx_rate: sample(7864320, 0), tx_rate: sample(4194304, 2) };
}
const methodFixtures = [
 { Name: 'gre', Title: 'Kernel GRE', Family: 'L3-Direct', SupportsFRP: true },
 { Name: 'ipip', Title: 'IPIP', Family: 'L3-Direct', SupportsFRP: true },
 { Name: 'xgre', Title: 'xGRE', Family: 'L3-Direct', SupportsFRP: true },
 { Name: 'wireguard', Title: 'WireGuard', Family: 'L3-Direct', ReverseAvailable: false },
 { Name: 'eoip', Title: 'EoIP', Family: 'L2-Direct', ReverseAvailable: false },
 { Name: 'vxlan', Title: 'VXLAN', Family: 'L2-Direct', ReverseAvailable: false },
 { Name: 'stealth-tcp', Title: 'Stealth TCP', Family: 'Stealth' },
 { Name: 'stealth-ws', Title: 'Stealth WebSocket', Family: 'Stealth' },
 { Name: 'game-udp', Title: 'Gaming UDP', Family: 'Gaming' },
 { Name: 'game-fec', Title: 'Gaming FEC', Family: 'Gaming', Overhead: 65 },
 { Name: 'game-dup', Title: 'Gaming Dual-Send', Family: 'Gaming' },
 ...['tcp', 'tcpmux', 'ws', 'wsmux', 'wss', 'wssmux', 'udp', 'quic-datagram', 'atlas', 'helios', 'faketcp'].map(Name => ({
  Name, Title: ({ws:'WebSocket', wsmux:'WebSocket + MUX', wss:'WebSocket Secure (TLS)', wssmux:'WebSocket Secure (TLS) + MUX', faketcp:'Fake TCP (TCP-header UDP tunnel + AEAD)'})[Name] || Name.toUpperCase(), Family: 'Reverse-L4', DirectAvailable: false
 })),
 { Name: 'game-dtls', Title: 'Gaming DTLS', Family: 'Gaming', Legacy: true },
 { Name: 'ip6gre', Title: 'IPv6 GRE', Family: 'L3-Direct', IPv6Underlay: true, Legacy: true },
 { Name: '6to4', Title: '6to4', Family: 'L3-Direct', SupportsFRP: true, SupportsIPv6Endpoint: false, Legacy: true },
].map(method => ({
 SupportsIPv6Endpoint: true,
 DirectAvailable: !method.Legacy,
 ReverseAvailable: !method.Legacy,
 ...method,
}));
const overview = () => ({ csrf_token: 'fixture-csrf', version: displayVersion, panel: config(), methods: methodFixtures, system: { hostname: 'edge-01', os: 'Ubuntu 24.04 LTS', ipv4: '198.51.100.10', ipv6: '', uptime_sec: 281520, cores: 8, cpu_pct: 18, mem_total: 8589934592, mem_used: 2147483648, disk_total: 85899345920, disk_used: 12884901888, swap_total: 0, swap_used: 0, ...hostRates(), rx_total: 120259084288, tx_total: 75161927680, load: [0.4, 0.5, 0.3] }, tunnels: state.tunnels, telemetry: telemetry(), total_traffic: totalTraffic() });
const makeTunnel = payload => ({ ...payload, name: 't' + (state.nextID = (state.nextID || 0) + 1), method: payload.method || 'gre', role: payload.role || 'iran', remote_ip: payload.remote_ip || '203.0.113.8', tun_local4: '10.77.1.1', tun_remote4: '10.77.1.2', token: 'fixture-token', setup_link: 'ctunnel://fixture', ports: payload.ports || [], state: 'up', status: { service: 'active', link_up: true, rx_bytes: 1048576, tx_bytes: 524288 }, mikrotik: '' });
const directResult = { method: 'gre', family: 'L3-Direct', mode: 'DIRECT', sent: 10, received: 10, rtt_ms: 4, jitter_ms: 1.2, down_mbps: 200, up_mbps: 180 };
const reverseResult = { method: 'rev+game-udp', family: 'Gaming', mode: 'REVERSE', sent: 10, received: 10, rtt_ms: 6, jitter_ms: 2, down_mbps: 120, up_mbps: 110 };
const incompleteResult = { ...directResult, method: 'fixture-partial', error: 'download throughput failed', download_status: 'failed', upload_status: 'ok', down_mbps: 0, up_mbps: 80 };
const echoResult = { ...directResult, method: 'fixture-echo', down_mbps: 0, up_mbps: 0 };
const resultRows = [directResult, reverseResult, incompleteResult, echoResult];
const sessionName = host => state.legacyCookie ? 'ct_session' : 'ct_session_v2_' + createHash('sha256').update('http|' + host.toLowerCase() + '|' + state.path).digest('hex').slice(0, 24);
const server = createServer(async (req, res) => {
 try {
  const prefix = state.path;
  const send = (status, data) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(data)); };
  // Chromium uses this fixture as a local HTTP proxy for panel.test. Serve
  // only our own origin so navigation does not depend on host DNS.
  if (req.url.startsWith('http://')) {
   const url = new URL(req.url);
   if (url.host !== 'panel.test:' + server.address().port) { send(404, {}); return; }
   req.url = url.pathname + url.search;
  }
  if (req.method === 'GET' && req.url.split('?')[0] === prefix + '/') {
   res.writeHead(200, { 'Content-Type': 'text/html', 'Content-Security-Policy': `default-src 'none'; script-src ${hash('script')}; style-src ${hash('style')}; connect-src 'self'; img-src 'self' data:; media-src 'self'; base-uri 'none'` }); res.end(html); return;
  }
  if (!req.url.startsWith(prefix + '/api/')) { send(404, {}); return; }
  const route = req.url.slice(prefix.length);
  const reqChunks = []; for await (const b of req) reqChunks.push(b);
  const rawBuf = Buffer.concat(reqChunks);
  const reqContentType = String(req.headers['content-type'] || '').toLowerCase();
  const isMultipart = reqContentType.startsWith('multipart/form-data');
  const raw = isMultipart ? '' : rawBuf.toString('utf8');
  const body = raw ? JSON.parse(raw) : {};
  if (route === '/api/login') {
   if (body.code !== fixtureCode) { send(401, { error: 'Wrong login code' }); return; }
   res.setHeader('Set-Cookie', `${sessionName(req.headers.host)}=fixture; Path=${prefix}/; HttpOnly; SameSite=Strict`); send(200, { ok: true }); setTimeout(() => state.releaseOverview?.(), 100); return;
  }
  if (route === '/api/overview' && state.holdOverview) {
   state.holdOverview = false; state.onOverviewHeld();
   await new Promise(resolve => { state.releaseOverview = resolve; });
  }
  const signedIn = !!req.headers.cookie?.split('; ').includes(sessionName(req.headers.host) + '=fixture');
  if (route === '/api/session') { send(200, { authenticated: signedIn }); return; }
  if (!signedIn) { send(401, { error: 'unauthorized' }); return; }
  if (req.method !== 'GET' && req.headers['x-csrf-token'] !== 'fixture-csrf') { send(403, { error: 'invalid CSRF token' }); return; }
  if (route.split('?')[0] === '/api/overview') { send(200, overview()); return; }
  const requestURL = new URL(route, 'http://fixture.invalid');
  if (['/api/sponsor', '/api/sponsor/image'].includes(requestURL.pathname)) { serveSponsor(req, res, requestURL, send); return; }
  if (route === '/api/hostips') { send(200, { public: '198.51.100.10', local: ['192.0.2.10'], local6: ['2001:db8::10'] }); return; }
  if (route === '/api/auto-refresh') {
   if (req.method === 'POST') {
    state.restartHours = body.hours;
    if (Number.isInteger(body.hour)) state.restartHour = body.hour;
    if (Number.isInteger(body.minute)) state.restartMinute = body.minute;
    if (!body.hours) { state.restartHour = 0; state.restartMinute = 0; }
   }
   send(200, { hours: state.restartHours || 0, hour: state.restartHour || 0, minute: state.restartMinute || 0, now: new Date().toISOString(), next: state.restartHours ? new Date(Date.now() + 3600000).toISOString() : null }); return;
  }
  if (route === '/api/telegram') {
   if (req.method === 'POST') state.telegram = body.remove ? {} : {
    ...body, token: body.token || state.telegram?.token || ''
   };
   send(200, state.telegram || {}); return;
  }
  if (route === '/api/self-update') {
   send(req.method === 'GET' ? 200 : 202, req.method === 'GET'
    ? { done: true, ok: false, stage: 'restart', disk_version: fixtureNextVersion, failed_service: 'fixture.service', log: 'Simulated restart failure' }
    : { started: true, from: displayVersion }); return;
  }
  if (route.startsWith('/api/fleet-update/')) {
   state.fleet ||= {
    policyCalls: [],
    startCalls: [],
    statusCalls: 0,
    cancelCalls: 0,
    statusQueue: [],
    conflictOnce: false,
    self: { hostname: 'hub-iran-01', version: displayVersion, arch: 'amd64', fleet_update_disabled: false },
    peers: [
     { name: 'kh-ready', role: 'kharej', method: 'gre', host: '10.77.1.2', transport: 'tunnel_ip', version: '2.2.1', arch: 'amd64', reachable: true, allowed: true },
     { name: 'kh-blocked', role: 'kharej', method: 'tcp', host: '10.77.2.2', transport: 'l4_socket', version: '2.2.1', arch: 'arm64', reachable: true, allowed: false, reason: 'remote fleet updates are disabled <img src=x onerror=window.__fuXss=1>' },
     { name: 'kh-down', role: 'kharej', method: 'wss', transport: 'unavailable', version: '2.2.0', arch: 'amd64', reachable: false, allowed: false, reason: 'peer unreachable' }
    ],
    status: { id: '', running: false, state: 'idle', include_self: false, peers: [] }
   };
   const f = state.fleet;
   if (route === '/api/fleet-update/peers' && req.method === 'GET') {
    send(200, { self: f.self, peers: f.peers }); return;
   }
   if (route === '/api/fleet-update/policy' && req.method === 'POST') {
    f.policyCalls.push(body);
    f.self.fleet_update_disabled = !!body.disabled;
    send(200, { ok: true, fleet_update_disabled: f.self.fleet_update_disabled }); return;
   }
   if (route === '/api/fleet-update/status' && req.method === 'GET') {
    f.statusCalls++;
    if (f.statusQueue.length) f.status = f.statusQueue.shift();
    send(200, f.status); return;
   }
   if (route === '/api/fleet-update/cancel' && req.method === 'POST') {
    f.cancelCalls++;
    f.status = { ...f.status, running: false, state: 'cancelled' };
    send(200, { ok: true, cancelled: true }); return;
   }
   if (route === '/api/fleet-update/start' && req.method === 'POST') {
    if (f.conflictOnce) {
     f.conflictOnce = false;
     f.status = { id: 'job-existing', running: true, state: 'running', mode: 'github', version: fixtureNextVersion, delivery: 'relay', include_self: false, peers: [{ name: 'kh-ready', role: 'kharej', method: 'gre', arch: 'amd64', old_version: '2.2.1', new_version: fixtureNextVersion, stage: 'streaming', percent: 55 }] };
     send(409, { error: 'fleet update job already running' }); return;
    }
    if (isMultipart) {
     f.startCalls.push({ kind: 'multipart', contentType: reqContentType, csrf: req.headers['x-csrf-token'], bodyText: rawBuf.toString('latin1') });
     f.status = { id: 'job-up', running: false, state: 'completed', mode: 'upload', delivery: 'relay', include_self: true, peers: [{ name: 'kh-ready', role: 'kharej', method: 'gre', arch: 'amd64', old_version: '2.2.1', new_version: fixtureNextVersion, stage: 'updated', percent: 100 }], self: { name: 'hub-iran-01', arch: 'amd64', old_version: displayVersion, new_version: fixtureNextVersion, stage: 'updated', percent: 100 } };
     send(202, f.status); return;
    }
    f.startCalls.push({ kind: 'json', contentType: reqContentType, csrf: req.headers['x-csrf-token'], body });
    if (body.confirm !== true) { send(400, { error: 'explicit confirm=true is required' }); return; }
    f.status = { id: 'job-gh', running: true, state: 'running', mode: body.mode, version: body.version, delivery: body.delivery, include_self: !!body.include_self, peers: [{ name: 'kh-ready', role: 'kharej', method: 'gre', arch: 'amd64', old_version: '2.2.1', new_version: fixtureNextVersion, stage: 'queued', percent: 0 }], self: body.include_self ? { name: 'hub-iran-01', arch: 'amd64', old_version: displayVersion, new_version: fixtureNextVersion, stage: 'queued', percent: 0 } : undefined };
    f.statusQueue = [
     { ...f.status, running: true, state: 'running', peers: [{ name: 'kh-ready', role: 'kharej', method: 'gre', arch: 'amd64', old_version: '2.2.1', new_version: fixtureNextVersion, stage: 'streaming', percent: 60 }], self: { name: 'hub-iran-01', arch: 'amd64', old_version: displayVersion, new_version: fixtureNextVersion, stage: 'queued', percent: 0 } },
     { ...f.status, running: false, state: 'completed', peers: [{ name: 'kh-ready', role: 'kharej', method: 'gre', arch: 'amd64', old_version: '2.2.1', new_version: fixtureNextVersion, stage: 'updated', percent: 100 }], self: { name: 'hub-iran-01', arch: 'amd64', old_version: displayVersion, new_version: fixtureNextVersion, stage: 'updated', percent: 100 } }
    ];
    send(202, f.status); return;
   }
  }
  if (route === '/api/bench') { send(200, { finished: req.method === 'POST', rows: [] }); return; }
  if (route.startsWith('/api/mtu?')) { send(200, { mtu: 1440 }); return; }
  if (['/api/optimize', '/api/restart-all', '/api/telegram/test'].includes(route)) { send(200, { ok: true }); return; }
  if (route === '/api/logout') {
   res.setHeader('Set-Cookie', sessionName(req.headers.host) + '=; Max-Age=0; Path=' + prefix + '/; HttpOnly; SameSite=Strict');
   send(200, { ok: true }); return;
  }
  if (route === '/api/settings?totp_setup=1') { send(200, { secret: 'FIXTURE', otpauth_uri: 'otpauth://totp/fixture' }); return; }
  if (route === '/api/backup') { send(200, { format: 'ctunnel-backup/1', tunnels: state.tunnels }); return; }
  if (route === '/api/proxy') {
   state.proxy ||= { enabled: false, running: false, type: 'socks5', port: 0, bind_scope: 'loopback', username: '', has_password: false };
   if (req.method === 'POST') {
    state.proxySaves = (state.proxySaves || 0) + 1;
    if (body.enabled) {
     state.proxy = {
      enabled: true, running: true, type: body.type, port: body.port, bind_scope: body.bind_scope,
      username: body.username, has_password: !!body.password || (state.proxy.has_password && body.username === state.proxy.username)
     };
    } else {
     state.proxy.enabled = state.proxy.running = false;
    }
   }
   send(200, state.proxy); return;
  }
  if (route === '/api/version' && req.method === 'GET') {
   if (preview) { send(200, { current: displayVersion, update_available: false }); return; }
   send(200, { current: displayVersion, latest: fixtureNextVersion, update_available: true, url: 'https://github.com/CIAUB/C-Tunnel/releases/tag/' + fixtureNextVersion, checked_at: new Date().toISOString() }); return;
  }
  if (route === '/api/tunnels') {
   state.createCalls++; state.lastCreate = body;
   const tunnel = makeTunnel(body); state.tunnels.push(tunnel);
   if (body.method === 'atlas') {
    Object.assign(tunnel.status, {
     atlas_path: 'udp', atlas_switches: 1, atlas_buffer_bytes: 2 * 1048576,
     atlas_buffer_limit: 64 * 1048576, atlas_buffer_peak: 3 * 1048576,
     atlas_backpressure: 4, atlas_memory_limit: 512 * 1048576, atlas_udp_queued_bytes: 524288
    });
   }
   if (body.stream_tls && state.awaitPeer && body.reverse && body.role === "kharej") {
    Object.assign(tunnel, { pending_peer_identity: true, state: 'inactive' });
    send(200, { ...tunnel, ok: false, error: 'import the listener setup link' }); return;
   }
   send(200, { ...tunnel, ok: !state.failStart, error: state.failStart ? 'Saved, but starting failed' : undefined }); return;
  }
  if (route === '/api/import' && req.method === 'POST') {
   assert.equal(body.link, 'ctunnel://listener-return');
   const tunnel = state.tunnels[0];
   Object.assign(tunnel, { pending_peer_identity: false, state: 'up', stream_pin: 'a'.repeat(64) });
   send(200, { ...tunnel, ok: true }); return;
  }
  const tunnelPath = route.match(/^\/api\/tunnels\/[^/?]+/)?.[0];
  const tunnel = tunnelPath && state.tunnels.find(t => tunnelPath === '/api/tunnels/' + t.name);
  if (tunnelPath && !tunnel) { send(404, {error: 'Tunnel not found'}); return; }
  if (route === tunnelPath && req.method === 'DELETE') {
   state.tunnels = state.tunnels.filter(t => t !== tunnel); send(200, { ok: true }); return;
  }
  if (route === tunnelPath + '/peer') {
   tunnel.remote_ip = body.remote_ip; send(200, { ok: true, remote_ip: body.remote_ip }); return;
  }
  if (route === tunnelPath + '/quota/add' || route === tunnelPath + '/quota/reset') {
   const t = tunnel;
   if (body.extra_gb) t.quota_gb = t.quota.quota_gb += body.extra_gb;
   else t.quota.used_bytes = 0;
   send(200, { ok: true }); return;
  }
  if (route === tunnelPath && req.method === 'PUT') {
   state.updateCalls++; state.lastUpdate = body;
   Object.assign(tunnel, body, { name: tunnel.name });
   send(200, { ...tunnel, ok: true }); return;
  }
  if (route === tunnelPath + '/restart') { state.restartCalls++; tunnel.status.uptime_sec = 0; send(200, { ok: true }); return; }
  if (route === tunnelPath + '/stop' && req.method === 'POST') { state.stopCalls++; tunnel.state = 'inactive'; tunnel.status.service = 'inactive'; tunnel.status.link_up = false; delete tunnel.status.uptime_sec; send(200, { ok: true }); return; }
  if (route === tunnelPath + '/start' && req.method === 'POST') { state.startCalls++; tunnel.state = 'up'; tunnel.status = { ...tunnel.status, service: 'active', link_up: true, uptime_sec: 0 }; send(200, { ok: true }); return; }
  if (route.startsWith(tunnelPath + '/logs?lines=') && req.method === 'GET') {
   send(200, { name: tunnel.name, unit: 'ctunnel@' + tunnel.name + '.service', since: 'Sun 2026-11-01 20:00:00 UTC', lines: ['2026-11-01T20:00:01+0000 edge ctunnel[1]: tunnel t1 up', '2026-11-01T20:00:02+0000 edge ctunnel-engine[2]: error: write device: input/output error'] }); return;
  }
  if (route === '/api/health' && req.method === 'GET') {
   send(200, { counts: { ok: 1, fail: 1 }, checks: [{ group: 'System', name: 'systemd', detail: 'available', level: 'ok' }, { group: 'Tunnel: t1', name: 'State', detail: 'failed', fix: 'Start, then Live Log if it stops', level: 'fail' }] }); return;
  }
  if (route === '/api/backup/restore' && req.method === 'POST') {
   state.restoreCalls++; state.lastRestore = body;
   send(200, { ok: true, created: body.tunnels.map(t => t.name), skipped: [], failed: [] }); return;
  }
  if (route === '/api/linktest/server/start' && req.method === 'POST') {
   state.listener = true;
   send(200, { active: true, link: 'ctunnel-test://fixture-link', host: '127.0.0.1', udp_port: 7712, tcp_port: 7711, raw_open: [4, 47], expires_at: new Date(Date.now() + 900000).toISOString(), rows: [] }); return;
  }
  if (route === '/api/linktest/server' && req.method === 'GET') {
   send(200, state.listener ? { active: true, link: 'ctunnel-test://fixture-link', host: '127.0.0.1', udp_port: 7712, tcp_port: 7711, raw_open: [4, 47], expires_at: new Date(Date.now() + 900000).toISOString(), rows: resultRows, report_text: 'FIXTURE VERDICT\\nDIRECT gre 200 Mbps' } : { active: false }); return;
  }
  if (route === '/api/linktest/server/stop' && req.method === 'POST') { state.listener = false; send(200, { ok: true }); return; }
  if (route === '/api/linktest/jobs' && req.method === 'POST') { state.jobStarted = true; send(202, { test_id: 'fixture-job', status: 'running' }); return; }
  if (['/api/linktest/jobs/fixture-job', '/api/linktest/jobs/fixture-job/stream'].includes(route) && req.method === 'GET') {
   const result = {
    test_id: 'fixture-job', status: 'done', rows: resultRows, text: 'DIRECT gre 200 Mbps\\nREVERSE rev+game-udp 120 Mbps',
    best: directResult, best_settings: { method: 'gre', mode: 'DIRECT', path_mtu: 1500, tunnel_mtu: 1440, rtt_ms: 4, down_mbps: 200, up_mbps: 180 },
    deployments: { direct: { test_id: 'fixture-direct', best: directResult }, reverse: { test_id: 'fixture-reverse', best: reverseResult } }, error: ''
   };
   if (route.endsWith('/stream')) {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store' });
    res.end('event: telemetry\ndata: ' + JSON.stringify(result) + '\n\n');
   } else send(200, result);
   return;
  }
  if (route === '/api/linktest') {
   send(200, { text: 'REVERSE frp+gre 8.0 ms 0% loss', deployment_available: true, test_id: 'fixture-measurement', best: { method: 'frp+gre', mode: 'REVERSE', rtt_ms: 8, down_mbps: 150, up_mbps: 120 } }); return;
  }
  if (route === '/api/deploy-best') {
   assert.ok(['fixture-direct', 'fixture-reverse'].includes(body.test_id)); state.deployCalls++;
   const tunnel = makeTunnel({ method: body.test_id === 'fixture-reverse' ? 'game-udp' : 'gre', reverse: body.test_id === 'fixture-reverse' }); state.tunnels.push(tunnel); send(200, { ...tunnel, ok: true }); return;
  }
  if (route === '/api/settings' && req.method === 'GET') { send(200, config()); return; }
  if (route === '/api/settings') {
   assert.equal(body.tls_mode, 'http'); state.path = body.base_path;
   if (state.afterSettingsMove) await state.afterSettingsMove();
   send(200, { ok: true, config: config(), url: `http://${req.headers.host}${state.path}/` }); return;
  }
  send(404, {});
 } catch (err) { res.writeHead(500); res.end(JSON.stringify({ error: err.message })); }
});
const portOption = preview ? process.env.CTUNNEL_PREVIEW_PORT : undefined;
if (portOption !== undefined && (!/^\d{1,5}$/.test(portOption) || Number(portOption) < 1 || Number(portOption) > 65535)) {
 throw new Error('CTUNNEL_PREVIEW_PORT must be an integer from 1 to 65535');
}
await new Promise(resolve => server.listen(Number(portOption || 0), '127.0.0.1', resolve));
const port = server.address().port;
if (preview) {
 const gib = 1024 ** 3;
 const samples = [
  {role: 'iran', method: 'gre', family: 'L3-Direct', remote_ip: '203.0.113.8', state: 'up', ports: ['80', '443', '8443=443', '8080', '9000', '9443'], rx: 124.8, tx: 36.2},
  {role: 'kharej', method: 'tcp', family: 'Reverse-L4', remote_ip: '198.51.100.24', state: 'up', ports: ['3000', '5432', '8081=80'], rx: 18.4, tx: 52.7},
  {role: 'iran', method: 'wss', family: 'Reverse-L4', remote_ip: '203.0.113.32', state: 'awaiting peer', ports: ['443', '8443=443'], rx: 0.3, tx: 0.1}
 ];
 for (const [index, {rx, tx, state: status, ...config}] of samples.entries()) {
  const t = makeTunnel(config);
  t.state = status;
  t.tun_local4 = '10.77.' + (index + 1) + '.1';
  t.tun_remote4 = '10.77.' + (index + 1) + '.2';
  t.status = {service: 'active', link_up: status === 'up', rx_bytes: Math.round(rx * gib), tx_bytes: Math.round(tx * gib)};
  if (index < 2) t.status.uptime_sec = [93241, 5945][index];
  state.tunnels.push(t);
 }
 console.log('Local fixture: http://127.0.0.1:' + port + state.path + '/');
 console.log('Login code: ' + fixtureCode);
 await new Promise(resolve => {
  process.once('SIGINT', resolve);
  process.once('SIGTERM', resolve);
 });
 server.closeAllConnections();
 await new Promise(resolve => server.close(resolve));
 process.exit(0);
}
const { chromium } = require(process.env.PLAYWRIGHT_PATH || 'playwright');
await mkdir('test-results', { recursive: true });
const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROMIUM_PATH || undefined, args: [`--proxy-server=http://127.0.0.1:${port}`] });
async function openCardMenuItem(card, name) {
 const more = card.locator('.tun-more-btn');
 if (await more.getAttribute('aria-expanded') !== 'true') {
  await more.click();
  await card.locator('.tun-more.on').waitFor({ state: 'visible' });
 }
 await card.getByRole('menuitem', { name, exact: true }).click();
}
async function openTunnelEditor(page) {
 await page.locator('#tunnels article.tun').first().locator('.tun-btn[data-act="edit"]').click();
 // The hash changes before its handler fills and opens the reused dialog.
 await page.locator('#dlg-new[open] #f-name:disabled').waitFor({ state: 'attached' });
}

async function login(page, race = false) {
 await page.goto(`http://panel.test:${port}${state.path}/`);
 await page.getByLabel('Login code', { exact: true }).fill(fixtureCode);
 if (race) {
  const held = new Promise(resolve => { state.onOverviewHeld = resolve; });
  state.holdOverview = true;
  await page.evaluate(() => { void refresh({ force: true, bootstrap: true }); });
  await Promise.race([held, new Promise((_, reject) => setTimeout(() => reject(new Error('overview was not held')), 5000))]);
 }
 await page.getByRole('button', { name: 'Log in', exact: true }).click();
 await page.getByRole('tab', { name: 'Tunnels', exact: true }).waitFor();
}
if (process.argv.includes('--ipv6-frp-only')) {
 try {
  const page = await browser.newPage();
  await login(page);
  await page.getByRole('tab', { name: 'Tunnels', exact: true }).click();
  await page.getByRole('button', { name: 'New tunnel', exact: true }).click();
  await page.getByLabel('IP address family', { exact: true }).selectOption('6');
  const method = page.locator('#f-method option[value="6to4"]');
  assert.equal(await method.isDisabled(), true, 'retired 6to4 is unavailable in Reverse');
  const gre = page.locator('#f-method option[value="gre"]');
  assert.equal(await gre.isDisabled(), false, 'Reverse GRE supports IPv6 peers');
  await page.locator('[data-tmode="0"]').click();
  await page.locator('[data-prof="eco"]').click();
  assert.equal(await method.isDisabled(), true, 'retired 6to4 is unavailable in Direct ECO');
  await page.locator('[data-prof="turbo"]').click();
  assert.equal(await method.isDisabled(), true, 'retired 6to4 is unavailable in Direct TURBO');
  assert.equal(await gre.isDisabled(), false, 'Direct TURBO GRE supports IPv6 peers');
 } finally {
  await browser.close();
  server.closeAllConnections();
  await new Promise(resolve => server.close(resolve));
 }
 console.log('IPv6 GRE availability passed. Retired 6to4 stayed unavailable.');
 process.exit(0);
}
if (process.argv.includes('--ipv6-only')) {
 try {
  const page = await browser.newPage();
  await login(page);
  await page.getByRole('tab', { name: 'Tunnels', exact: true }).click();
  await page.getByRole('button', { name: 'New tunnel', exact: true }).click();
  const family = page.getByLabel('IP address family', { exact: true });
  assert.equal(await family.inputValue(), '4');
  assert.equal(await page.locator('#f-method option[value="ip6gre"]').isDisabled(), true);
  await page.locator('[data-tmode="0"]').click();
  await family.selectOption('6');
  assert.equal(await page.locator('#f-method option[value="faketcp"]').isDisabled(), true);
  assert.equal(await page.locator('#f-method option[value="ip6gre"]').isDisabled(), true);
  await page.locator('#f-method').selectOption('xgre');
  await page.getByLabel('Kharej server IP', { exact: true }).fill('2001:db8::20');
  await page.locator('#dlg-new summary').click();
  await page.getByRole('button', { name: 'Local: 2001:db8::10', exact: true }).click();
  assert.equal(await page.locator('#f-local').inputValue(), '2001:db8::10');
  await page.locator('#create-form [type=submit]').click();
  await page.locator('#dlg-link').waitFor({ state: 'visible' });
  assert.equal(state.lastCreate.address_family, '6');
  assert.equal(state.lastCreate.local_ip, '2001:db8::10');
  assert.equal(state.lastCreate.remote_ip, '2001:db8::20');
  await page.locator('#dlg-link .dfoot [data-close]').click();
  await openTunnelEditor(page);
  assert.equal(await family.inputValue(), '6');
  assert.equal(await page.locator('#f-method').inputValue(), 'xgre');
 } finally {
  await browser.close();
  server.closeAllConnections();
  await new Promise(resolve => server.close(resolve));
 }
 console.log('IPv6 tunnel form passed');
 process.exit(0);
}

const errors = [];
const consoleErrors = [];
const expectedHTTP = new Map();
function watchPage(page) {
 page.setDefaultTimeout(45000);
 const expectedResourceErrors = new Set();
 page.on('crash', () => errors.push('Browser page crashed: ' + new URL(page.url()).pathname));
 page.on('pageerror', error => errors.push(error.message));
 page.on('response', response => {
  if (response.status() < 400) return;
  const path = new URL(response.url()).pathname.replace(state.path, '');
  const method = response.request().method();
  const status = response.status();
  const expectedAuth = status === 401 && ((method === 'POST' && path === '/api/login') || (method === 'GET' && ['/api/overview', '/api/hostips', '/api/sponsor'].includes(path)));
  const injectedProxyError = status === 503 && method === 'POST' && path === '/api/proxy';
  const expectedFleetConflict = status === 409 && method === 'POST' && path === '/api/fleet-update/start';
  const description = `${status} ${method} ${path}`;
  if (expectedAuth || injectedProxyError || expectedFleetConflict) {
   expectedResourceErrors.add(response.url());
   expectedHTTP.set(description, (expectedHTTP.get(description) || 0) + 1);
  } else errors.push(description);
 });
 page.on('console', message => {
  if (message.type() !== 'error') return;
  if (message.text().startsWith('Failed to load resource:') && expectedResourceErrors.has(message.location().url)) return;
  consoleErrors.push(message.text() + ' ' + message.location().url);
 });
 return page;
}
async function exerciseTunnelTelemetry() {
 reset();
 for (let index = 0; index < 4; index++) state.tunnels.push(makeTunnel({ family: 'L3-Direct' }));
 const [first, second, third, waiting] = state.tunnels;
 first.port = 10000;
 first.remote_ip = '2001:db8::8';
 second.port = 443;
 third.port = 9000;
 waiting.port = 10100;
 first.status.uptime_sec = 0;
 second.status.uptime_sec = 3661;
 third.state = 'inactive';
 third.quota = { active: true, stopped: true, quota_gb: 25 };
 waiting.state = 'awaiting peer';
 const observed = { rate_valid: true, rx_mbps: 0, tx_mbps: 22, ping_ok: true, rtt_ms: 10, jitter_ms: 0, loss_pct: 0 };
 let payload = { ...overview(), telemetry: {
  ...telemetry(), tunnels: {
   [first.name]: { ...observed, tx_mbps: 22.049, tx_history: [10, 22.049, 25.568], rx_history: [0, 0.00021378, 0] },
   [second.name]: { ...observed, rx_mbps: 42, tx_mbps: 0, rtt_ms: 30, jitter_ms: 2 },
   [third.name]: { ...observed, rate_valid: false, ping_ok: false, rtt_ms: 100, jitter_ms: 100 },
   [waiting.name]: { ...observed, tx_mbps: 0, rtt_ms: 200, jitter_ms: 200 },
  },
 } };
 const page = watchPage(await browser.newPage({ locale: 'en-US', viewport: { width: 1440, height: 900 } }));
 try {
  await page.route('**/api/overview', route => route.fulfill({ json: payload }));
  await login(page);
  const overviewView = page.locator('#view-overview');
  const alerts = overviewView.locator('#ov-alerts');
  await alerts.getByText('1 tunnel stopped by traffic quota', {exact:true}).waitFor();
  assert.equal(await alerts.evaluate(el => el.previousElementSibling?.id === 'overview-traffic' && el.nextElementSibling?.id === 'traffic-summary-bar'), true);
  assert.doesNotMatch(await overviewView.innerText(), /awaiting peer/i);
  await page.locator('#nav-tunnels').click();
  const card = page.getByRole('article', { name: first.name, exact: true });
  // 2-up calm matte card face shows headline ping, live caption, inline quality, endpoints wire, and footer totals.
  assert.equal(await card.locator('.tun-headline').textContent(), '10ms');
  assert.match(await card.locator('.tun-hcap').textContent(), /↓ 0 .*↑ 22 /);
  assert.match(await card.locator('.tun-qual').innerText(), /Jitter 0 ms.*Loss 0%/s);
  assert.doesNotMatch(await card.locator('.tun-qual').innerText(), /Lanes|Uptime/);
  assert.match(await card.locator('.tun-lines').textContent(), /2001:db8::8/);
  assert.match(await card.locator('.tun-mstats').textContent(), /25\.6 Mb\/s peak/);
  assert.equal(await page.getByRole('article', { name: waiting.name, exact: true }).locator('.state').textContent(), 'Awaiting peer');
  const secondCard = page.getByRole('article', { name: second.name, exact: true });
  assert.equal(await secondCard.locator('.tun-headline').textContent(), '30ms');
  assert.match(await secondCard.locator('.tun-qual').innerText(), /Jitter 2 ms.*Loss 0%.*Uptime 1h 1m/s);
  const thirdCard = page.getByRole('article', { name: third.name, exact: true });
  assert.equal(await thirdCard.locator('.tun-headline').textContent(), '—No ping');
  assert.equal(await thirdCard.locator('.state').textContent(), 'Quota stopped');

  const sort = page.locator('#t-sort');
  const names = () => page.locator('#tunnels article.tun').evaluateAll(cards => cards.map(c => c.getAttribute('aria-label')));
  assert.equal(await sort.inputValue(), 'port');
  assert.deepEqual(await names(), [second.name, third.name, first.name, waiting.name]);
  await sort.selectOption('high');
  assert.deepEqual(await names(), [second.name, first.name, waiting.name, third.name]);
  await sort.selectOption('low');
  assert.deepEqual(await names(), [waiting.name, first.name, second.name, third.name]);
  payload.telemetry.tunnels[waiting.name].rx_mbps = 100;
  await page.waitForFunction(name => document.querySelector('#tunnels article.tun')?.getAttribute('aria-label') === name, first.name);
  assert.deepEqual(await names(), [first.name, second.name, waiting.name, third.name]);
  await sort.selectOption('port');
  const absent = { ...observed, rate_valid: false, loss_pct: 66.7 };
  payload = { ...payload, telemetry: {
   ...telemetry(), tunnels: { [first.name]: absent },
  } };
  await page.goto(`http://panel.test:${port}${state.path}/#/`);
  await page.reload();
  await page.locator('#app:not([aria-busy])').waitFor();
  await page.locator('#nav-tunnels').click();
  assert.equal(await card.locator('.tun-headline').textContent(), '10ms');
  assert.match(await card.locator('.tun-qual').textContent(), /Loss 66\.7%/);
  assert.doesNotMatch(await card.locator('.tun-hcap').textContent(), /↓/);
 } finally { await page.close(); }
}

async function exerciseRecordedTraffic() {
 reset();
 const tests = [
  [{ recorded_bytes:'303009942733', rx_bytes:930, tx_bytes:30, archived_rx_bytes:33 }, '282.2 GiB', /^303,009,942,733 B/],
  [{ recorded_bytes:'9007199254740993' }, null, /^9,007,199,254,740,993 B/],
  [{ recorded_bytes:'0', rx_bytes:930, tx_bytes:30 }, '0 B', /^0 B/],
  [{ recorded_bytes:'2048', partial:true }, '≥ 2 KiB', /2,048 B.*Some counters are unavailable/],
  [{ recorded_bytes:null, rx_bytes:930, tx_bytes:30 }, '—'],
  [{ rx_bytes:930, tx_bytes:30, archived_rx_bytes:33 }, '960 B', /^960 B/],
  [{ rx_bytes:930 }, '—'],
  [undefined, '—'],
 ];
 let total = tests[0][0];
 const page = watchPage(await browser.newPage({ locale:'en-US' }));
 try {
  await page.route('**/api/overview', route => {
   const payload = overview();
   Object.assign(payload.telemetry.aggregate, {rx_total:7000, tx_total:8000});
   return route.fulfill({json:{...payload, total_traffic:total}});
  });
  await login(page);
  const consumed = page.locator('#traffic-consumed');
  assert.equal(await page.locator('#traffic-consumed-label').textContent(), 'Total transferred across all tunnels');
  for (const [payload, expected, exact] of tests) {
   total = payload;
   await page.evaluate(() => refresh({force:true}));
   const text = (await consumed.textContent()).replace(/\s+/g, ' ').trim();
   if (expected !== null) assert.equal(text, expected);
   if (exact) assert.match(await consumed.getAttribute('title'), exact);
  }
 } finally { await page.close(); }
}

async function exerciseLoadingFeedback() {
 reset();
 state.tunnels.push(makeTunnel({ role: 'iran' }));
 const page = watchPage(await browser.newPage({ locale: 'fa-IR', viewport: { width: 390, height: 844 } }));
 const origin = `http://panel.test:${port}${state.path}`;
 const hold = async (pattern, wait = 10000) => {
  let received;
  const request = new Promise(resolve => { received = resolve; });
  await page.route(pattern, received, { times: 1 });
  return {
   get request() {
    let timer;
    const timeout = new Promise((_, reject) => {
     timer = setTimeout(() => reject(new Error(`No request for ${pattern}`)), wait);
    });
    return Promise.race([request, timeout]).finally(() => clearTimeout(timer));
   }
  };
 };
 const busy = id => page.locator(`${id}[aria-busy="true"]`);
 try {
  await page.goto(origin + '/#/tunnels');
  await page.locator('#login-code').fill(fixtureCode);
  const initial = await hold('**/api/overview');
  const sponsorGet = await hold(/\/api\/sponsor(?:\?.*)?$/, 30000);
  await page.locator('#login-form [type=submit]').click();
  const overview = await initial.request;
  await busy('#app').waitFor();
  assert.equal(await page.locator('#app').evaluate(app => app.inert), true);
  const skeleton = page.locator('#tunnels .tunnel-skeleton').first();
  await skeleton.waitFor();
  const positionInView = node => node.getBoundingClientRect().top - node.closest('.view').getBoundingClientRect().top;
  const initialPosition = await skeleton.evaluate(positionInView);
  await overview.continue();
  const card = page.locator('#tunnels article.tun').first();
  await card.waitFor();
  await busy('#app').waitFor({ state: 'hidden' });
  assert.equal(await page.locator('#app').evaluate(app => app.inert), false);
  assert.ok(Math.abs(await card.evaluate(positionInView) - initialPosition) <= 2);
  assert.equal(await page.locator('#tunnels .tunnel-skeleton').count(), 0);
  const sponsor = await sponsorGet.request;
  await busy('#panel-sponsor').waitFor();
  assert.equal(await card.isVisible(), true, 'sponsor loading should not hide the current tab');
  await sponsor.fulfill({ json: {} });
  const sponsorSlot = page.locator('#panel-sponsor');
  await sponsorSlot.waitFor({ state: 'hidden' });
  assert.equal(await sponsorSlot.boundingBox(), null);

  const search = page.locator('#t-search');
  await page.locator('#t-extra-filter').selectOption('kharej');
  await search.fill('missing');
  const empty = page.locator('#tunnels .empty');
  assert.equal(await empty.getAttribute('dir'), 'rtl');
  const clear = empty.getByRole('button', { name: 'پاک‌کردن فیلترها' });
  await clear.focus();
  await page.keyboard.press('Enter');
  await card.waitFor();
  assert.equal(await search.inputValue(), '');
  assert.equal(await search.evaluate(el => document.activeElement === el), true);
  assert.equal(await page.locator('#t-segments [data-filter="all"]').getAttribute('aria-pressed'), 'true');

  const proxyGet = await hold('**/api/proxy');
  await page.locator('#nav-manage').click();
  const proxy = await proxyGet.request;
  await busy('#px-summary').waitFor();
  await proxy.continue();
  await busy('#px-summary').waitFor({ state: 'hidden' });
  assert.equal(await page.locator('#px-state').textContent(), 'خاموش');
  await page.locator('#nav-tunnels').click();

  const firstRestart = await hold('**/api/restart-all');
  await page.locator('#btn-restart-all').click();
  await page.locator('#c-ok').click();
  const restart = await firstRestart.request;
  await busy('#btn-restart-all').waitFor();
  assert.equal(await page.locator('#btn-restart-all-2').isDisabled(), true);
  await restart.fulfill({ json: { ok: false, error: 'Fixture restart refused' } });
  await page.locator('#toast').filter({ hasText: 'Fixture restart refused' }).waitFor();
  await busy('#btn-restart-all').waitFor({ state: 'hidden' });
  assert.equal(await page.locator('#btn-restart-all-2').isEnabled(), true);

  const retriedRestart = await hold('**/api/restart-all');
  const background = await hold('**/api/overview');
  await page.locator('#btn-restart-all').click();
  await page.locator('#c-ok').click();
  const retry = await retriedRestart.request;
  await retry.continue();
  const refresh = await background.request;
  assert.equal(await card.isVisible(), true);
  assert.equal(await busy('#app').count(), 0);
  assert.equal(await page.locator('#tunnels .tunnel-skeleton').count(), 0);
  await refresh.continue();
  await busy('#btn-restart-all').waitFor({ state: 'hidden' });

  const stopping = await hold('**/api/tunnels/t1/stop');
  await openCardMenuItem(card, 'توقف');
  await page.locator('#c-ok').click();
  const stop = await stopping.request;
  await card.locator('button[aria-busy="true"]').waitFor();
  await stop.continue();
  await card.locator('.state').filter({ hasText: 'متوقف' }).waitFor();
  await card.locator('.tun-more-btn').click();
  await card.getByRole('menuitem', { name: 'شروع', exact: true }).waitFor();
  await page.keyboard.press('Escape');

  const listenerGet = await hold('**/api/linktest/server');
  await page.locator('#nav-test').click();
  const listener = await listenerGet.request;
  await busy('#t-iran-panel').waitFor();
  assert.equal(await page.locator('#t-iran-panel .test-actions').evaluate(actions => actions.inert), true);
  await listener.continue();
  await busy('#t-iran-panel').waitFor({ state: 'hidden' });
  await page.locator('#t-mode-kharej').click();
  await page.locator('#t-link').fill('ctunnel-test://fixture-link');
  const firstJob = await hold('**/api/linktest/jobs');
  await page.locator('#t-btn').click();
  const rejectedJob = await firstJob.request;
  await busy('#t-btn').waitFor();
  await rejectedJob.fulfill({ json: { error: 'Fixture job refused' } });
  await page.locator('#test-error').filter({ hasText: 'Fixture job refused' }).waitFor();
  assert.equal(await page.locator('#t-btn').isEnabled(), true);
  const jobStream = await hold('**/api/linktest/jobs/fixture-job/stream');
  await page.locator('#t-btn').click();
  const stream = await jobStream.request;
  await busy('#t-btn').waitFor();
  assert.equal(await page.locator('#t-btn').isDisabled(), true);
  await stream.continue();
  await busy('#t-btn').waitFor({ state: 'hidden' });
  assert.equal(await page.locator('#t-btn').isEnabled(), true);
 } finally { await page.close(); }
}

async function exercisePalette(page, fa) {
 const palette = page.locator('#cmd-palette');
 const search = palette.getByRole('combobox');
 const options = palette.getByRole('option');
 const opener = page.locator('#cmd-open');
 assert.ok(await opener.locator('svg use').evaluate(e => e.getBBox().width > 0));
 await opener.focus();
 await page.keyboard.press('Control+k');
 await search.waitFor();
 assert.equal(await search.getAttribute('id'), 'cmd-search');
 assert.equal(await search.evaluate(el => el === document.activeElement), true);
 assert.equal(await search.evaluate(el => getComputedStyle(el).direction), fa ? 'rtl' : 'ltr');
 const active = () => search.getAttribute('aria-activedescendant');
 const first = await active();
 assert.ok(first);
 await page.keyboard.press('ArrowDown');
 assert.notEqual(await active(), first);
 await page.keyboard.press('ArrowUp');
 assert.equal(await active(), first);
 await search.fill('no-matching-command-162');
 assert.equal(await options.count(), 0);
 await page.keyboard.press('Enter');
 assert.equal(await palette.isVisible(), true);
 await page.keyboard.press('Escape');
 await page.waitForFunction(() => document.activeElement.id === 'cmd-open');

 const actions = [
  ['پروکسی داخلی','Built-in Proxy','#dlg-proxy'],
  ['بررسی سلامت','Health Check','#dlg-health'],
  ['تنظیمات پنل','Panel Settings','#dlg-settings'],
  ['پشتیبان‌گیری و بازیابی','Backup & Restore','#view-manage']
 ];
 for (const [persian, english, panel] of actions) {
  await opener.click();
  // Search in the opposite language to the current interface.
  await search.fill(fa ? english : persian);
  await options.filter({hasText:fa ? persian : english}).waitFor();
  await page.keyboard.press('Enter');
  await palette.waitFor({state:'hidden'});
  await page.locator(panel).waitFor();
  if (panel.startsWith('#dlg-')) {
   await page.keyboard.press('Control+k');
   await search.waitFor();
   await page.keyboard.press('Escape');
   await palette.waitFor({state:'hidden'});
   assert.equal(await page.locator(panel).isVisible(), true);
   await page.keyboard.press('Escape');
   await page.locator(panel).waitFor({state:'hidden'});
  }
 }
 // Start from a known appearance, then exercise both directions on each viewport.
 await page.locator('#theme-btn').click();
 await page.locator('[data-mode="light"]').click();
 await page.keyboard.press('Escape');
 for (const mode of ['dark','light']) {
  await opener.click();
  await search.fill('Toggle Light/Dark Theme');
  await options.first().waitFor();
  await page.keyboard.press('Enter');
  await palette.waitFor({state:'hidden'});
  assert.equal(await page.locator('html').getAttribute('data-theme'), mode);
  await opener.click();
  assert.equal(await palette.evaluate(el => {
   const rect = el.getBoundingClientRect();
   return rect.left >= -1 && rect.right <= innerWidth + 1 && rect.top >= -1 && rect.bottom <= innerHeight + 1 && el.scrollWidth <= el.clientWidth + 1;
  }), true, 'Command palette fits viewport in ' + mode + ' mode');
  await page.keyboard.press('Escape');
 }
 await page.locator('#nav-tunnels').click();
 await page.locator('[data-filter="down"]').click();
 await page.locator('#t-search').fill('edge-stopped');
 await page.locator('#nav-overview').click();
 await page.keyboard.press('Meta+k');
 await search.fill('edge-gre');
 await options.filter({hasText:'edge-gre'}).click();
 await page.locator('article.tun:focus').waitFor();
 assert.equal(await page.evaluate(() => location.hash), '#/tunnels');
 assert.equal(await page.locator('article.tun:focus h3').textContent(), 'edge-gre');
 assert.equal(await page.locator('#t-search').inputValue(), '');
 assert.equal(await page.locator('[data-filter="all"]').getAttribute('aria-pressed'), 'true');
}

async function copyAndRead(page, control, value, label) {
 // Clear before each click to ensure even a repeated copy performed a new write.
 await page.evaluate(() => navigator.clipboard.writeText(''));
 await control.click();
 await page.waitForFunction(expected => navigator.clipboard.readText().then(text => text === expected), value);
 await page.waitForFunction(expected => document.querySelector('#toast').textContent === expected, label);
}

async function exerciseTunnelControls(locale, viewport) {
 reset();
 const fa = locale === 'fa-IR';
 const rules = ['80', '443', '8443=443', '9090=81'];
 for (const [name, settings] of [
  ['edge-gre', {method: 'gre', family: 'L3-Direct', ports: rules}],
  ['edge-wss', {method: 'wss', family: 'Reverse-L4', stream_tls: true}],
  ['edge-stopped', {method: 'gre', family: 'L3-Direct', state: 'inactive'}],
  ['edge-waiting', {method: 'gre', family: 'L3-Direct', state: 'awaiting peer'}]
 ]) state.tunnels.push({...makeTunnel(settings), ...settings, name});
 const origin = 'http://127.0.0.1:' + port;
 const context = await browser.newContext({locale, viewport, reducedMotion: 'reduce'});
 try {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'], {origin});
  const page = watchPage(await context.newPage());
  // Exercise a missing direction and a single zero measurement.
  await page.route('**/api/overview', async route => {
   const response = await route.fetch();
   if (!response.ok()) return route.fulfill({response});
   const data = await response.json();
   const waiting = data.telemetry.tunnels['edge-waiting'];
   delete waiting.rx_history;
   waiting.tx_history = [0];
   await route.fulfill({response, json: data});
  });
  await page.goto(origin + state.path + '/');
  await page.locator('#login-code').fill(fixtureCode);
  await page.locator('#login-form [type=submit]').click();
  await page.locator('#nav-tunnels').click();
  const cards = page.locator('#tunnels article.tun');
  const card = name => cards.filter({has: page.getByRole('heading', {name, exact:true})});
  const first = card('edge-gre');
  const names = fa ? ['همه', 'متصل', 'آفلاین', 'رمزگذاری‌شده'] : ['All', 'Connected', 'Offline', 'Encrypted'];
  const keys = ['all', 'up', 'down', 'encrypted'];
  const expected = [['edge-gre', 'edge-wss', 'edge-stopped', 'edge-waiting'], ['edge-gre', 'edge-wss'], ['edge-stopped'], ['edge-wss']];
  for (const [i,key] of keys.entries()) {
   const filter = page.locator('[data-filter="' + key + '"]');
   assert.equal(await filter.textContent(), names[i]);
   await filter.click();
   assert.equal(await filter.getAttribute('aria-pressed'), 'true');
   assert.deepEqual((await cards.locator('h3').allTextContents()).sort(), [...expected[i]].sort());
  }
  const extra = page.locator('#t-extra-filter');
  await extra.selectOption('quota');
  assert.equal(await cards.count(), 0);
  await page.locator('[data-filter="all"]').click();
  assert.equal(await extra.inputValue(), '');
  assert.equal(await page.locator('#t-toolbar').evaluate(el => getComputedStyle(el).direction), fa ? 'rtl' : 'ltr');
  const spark = first.locator('svg.tun-mchart');
  assert.equal(await spark.isVisible(), true);
  assert.equal(await spark.locator('path[stroke]').count(), 1, 'only the curve line carries a stroke attribute, not the filled area');
  assert.match(await spark.locator('path[stroke]').getAttribute('d'), /^M.+L/);
  assert.match(await first.locator('.tun-mstats').textContent(), /Mb\/s/);
  const sparse = card('edge-waiting').locator('svg.tun-mchart');
  assert.equal(await sparse.isVisible(), false, 'single-sample tunnel hides sparkline field cleanly');
  const search = page.locator('#t-search');
  await search.fill(fa ? 'gre ۸۴۴۳' : 'gre 8443');
  assert.deepEqual(await cards.locator('h3').allTextContents(), ['edge-gre']);
  await search.fill('edge-stopped');
  assert.equal(await cards.count(), 1);
  await search.fill('no-such-endpoint');
  assert.equal(await cards.count(), 0);
  await search.fill('');
  assert.equal(await first.locator('.tun-more-btn').getAttribute('aria-expanded'), 'false');
  await first.locator('.tun-more-btn').focus();
  await page.keyboard.press('ArrowDown');
  await first.locator('.tun-more.on').waitFor({ state: 'visible' });
  await page.keyboard.press('Escape');
  await first.locator('.tun-more-btn:focus').waitFor();
  assert.equal(await first.locator('.tun-more-btn').getAttribute('aria-expanded'), 'false');
  const copied = fa ? 'کپی شد ✓' : 'Copied ✓';
  await copyAndRead(page, first.locator('.tun-lines button.ip-btn'), '203.0.113.8', copied);
  const more = first.locator('.tun-kind button.q');
  await more.focus();
  await page.keyboard.press('Space');
  const dialog = page.locator('#dlg-ports');
  await dialog.waitFor();
  await page.locator('#ports-search').fill('9090');
  assert.equal(await dialog.locator('.port-card').count(), 1);
  await copyAndRead(page, dialog.getByRole('button', {name:(fa ? 'کپی قانون پورت ' : 'Copy port rule ') + '9090=81', exact:true}), '9090=81', copied);
  await copyAndRead(page, page.locator('#ports-copy-all'), rules.join(', '), copied);
  await page.keyboard.press('Escape');
  await first.locator('.tun-kind button.q:focus').waitFor();
  await page.goto(origin + state.path + '/#/t/edge-gre/link');
  await page.locator('#dlg-link').waitFor();
  for (const id of ['d-copy','d-link']) await copyAndRead(page, page.locator('#' + id), 'ctunnel://fixture', copied);
  await page.keyboard.press('Escape');
  await page.locator('#dlg-link').waitFor({state:'hidden'});
  await page.locator('#nav-tunnels').click();
  await exercisePalette(page, fa);
 } finally { await context.close(); }
}

async function assertSponsorLayout(sponsor, tab, width, present) {
 const geometry = await sponsor.evaluate((slot, name) => {
  const rail = document.querySelector('.rail'), menu = rail.querySelector('.rail-menu');
  const main = document.getElementById('panel-content'), view = document.getElementById('view-' + name);
  const chart = document.getElementById('overview-traffic'), heading = document.getElementById('overview-heading');
  const resources = document.getElementById('overview-resources');
  const media = slot.querySelector('.sc-media.ready :is(img,video)');
  const box = node => {
   if (!node) return null;
   const { top, bottom, left, right, width, height } = node.getBoundingClientRect();
   return { top, bottom, left, right, width, height };
  };
  const railStyle = getComputedStyle(rail);
  return { nested:slot.parentElement === rail && menu.nextElementSibling === slot, rail:box(rail), menu:box(menu),
   railEnd:parseFloat(railStyle.paddingBlockEnd) + parseFloat(railStyle.borderBlockEndWidth),
   sponsor:box(slot), media:box(media), main:box(main), view:box(view), chart:box(chart),
   resourceOrder:heading.nextElementSibling === resources && resources.nextElementSibling === chart, divider:getComputedStyle(heading).borderBlockEndWidth,
   overflow:document.documentElement.scrollWidth > innerWidth + 1 };
 }, tab);
 assert.equal(geometry.nested, true);
 assert.equal(geometry.overflow, false);
 if (tab === 'overview') {
  assert.equal(geometry.resourceOrder, true);
  assert.equal(geometry.divider, '0px');
  assert.ok(Math.abs(geometry.chart.left - geometry.view.left) <= 1 && Math.abs(geometry.chart.width - geometry.view.width) <= 1,
   `Overview chart must fill the main view: ${JSON.stringify(geometry)}`);
 }
 if (!present) {
  assert.equal(await sponsor.boundingBox(), null);
  assert.ok(Math.abs(geometry.rail.bottom - geometry.menu.bottom - geometry.railEnd) <= 1,
   `empty sponsor leaves a rail gap on ${tab}: ${JSON.stringify(geometry)}`);
  return;
 }
 const menuGap = geometry.sponsor.top - geometry.menu.bottom;
 assert.ok(menuGap >= -1 && menuGap <= 24, `sponsor must sit immediately under the menu: ${JSON.stringify(geometry)}`);
 if (width > 850) {
  assert.ok(geometry.sponsor.right <= geometry.main.left && geometry.sponsor.left >= geometry.rail.left);
  assert.ok(Math.abs(geometry.media.width - geometry.sponsor.width) <= 4, `desktop creative must fill the rail: ${JSON.stringify(geometry)}`);
 } else {
  assert.ok(geometry.sponsor.bottom <= geometry.main.top && geometry.sponsor.left >= geometry.rail.left && geometry.sponsor.right <= geometry.rail.right);
  assert.ok(geometry.media.width > 0 && geometry.media.width < geometry.sponsor.width, `mobile sponsor must keep its horizontal layout: ${JSON.stringify(geometry)}`);
 }
}

async function exerciseMissingSponsor(page, sponsor, width) {
 const url = /\/api\/sponsor(?:\?.*)?$/;
 await page.route(url, route => route.fulfill({ json: {} }), { times: 1 });
 const [response] = await Promise.all([page.waitForResponse(url), page.reload()]);
 assert.equal(response.status(), 200);
 await sponsor.waitFor({state:'hidden'});
 for (const tab of ['manage', 'test', 'tunnels', 'overview']) {
  await page.locator(`#nav-${tab}`).click();
  await page.locator(`#view-${tab}`).waitFor();
  assert.equal(await sponsor.count(), 1);
  await assertSponsorLayout(sponsor, tab, width, false);
 }
}

async function exerciseSharedSponsor() {
 for (const [width, theme] of [[1440, 'dark'], [390, 'light']]) {
  reset();
  state.tunnels.push(makeTunnel({role:'iran'}));
  const page = watchPage(await browser.newPage({ viewport: { width, height: 900 }, colorScheme: theme, locale: 'en-US' }));
  let requests = 0, releaseOverview;
  const overviewWait = new Promise(resolve => { releaseOverview = resolve; });
  page.on('request', request => { if (/\/api\/sponsor$/.test(new URL(request.url()).pathname)) requests++; });
  try {
   await page.clock.install();
   await page.addInitScript(() => {
    let hidden = false;
    Object.defineProperty(document, 'hidden', { get: () => hidden });
    window.setSponsorVisibility = value => { hidden = value; document.dispatchEvent(new Event('visibilitychange')); };
   });
   await page.goto(`http://panel.test:${port}${state.path}/#/tunnels`);
   await page.locator('#login-code').fill(fixtureCode);
   await page.route('**/api/overview', async route => { await overviewWait; await route.continue(); }, {times:1});
   await page.locator('#login-form [type=submit]').click();
   const skeleton = page.locator('#tunnels .tunnel-skeleton').first();
   const sponsor = page.locator('#panel-sponsor');
   await skeleton.waitFor();
   await sponsor.waitFor();
   const initial = (await skeleton.boundingBox()).y;
   releaseOverview();
   const card = page.locator('#tunnels article.tun').first();
   await card.waitFor();
   const image = sponsor.locator('.sc-media.ready img');
   await image.waitFor();
   const shift = Math.abs((await card.boundingBox()).y - initial);
   assert.ok(shift <= 2, `sponsor hydration shifted the first card ${shift}px at ${width}px`);
   const original = await image.elementHandle();
   await page.evaluate(node => { window.firstSponsorMedia = node; }, original);
   for (const tab of ['manage', 'test', 'tunnels', 'overview']) {
    await page.locator(`#nav-${tab}`).click();
    await page.locator(`#view-${tab}`).waitFor();
    assert.equal(await sponsor.count(), 1);
    assert.equal(await sponsor.locator('.sc-card').count(), 1);
    assert.equal(await image.evaluate(node => node === window.firstSponsorMedia), true);
    await assertSponsorLayout(sponsor, tab, width, true);
   }
   assert.equal(requests, 1, 'switching tabs should not refetch sponsorship or replace media');
   if (width < 850) { await exerciseMissingSponsor(page, sponsor, width); continue; }

   const next = sponsor.getByRole('button', { name: 'Switch sponsor preview' });
   await page.route(/\/api\/sponsor\?exclude=/, route => route.fulfill({ contentType: 'application/json', body: '{bad' }), { times: 1 });
   await next.click();
   await page.waitForFunction(() => !document.querySelector('#panel-sponsor .sc-next').disabled);
   assert.equal(await image.evaluate(node => node === window.firstSponsorMedia), true, 'rotation failure should keep the existing image');
   await next.click();
   const video = sponsor.locator('.sc-media.ready video');
   await video.waitFor();
   await page.waitForFunction(() => !document.querySelector('#panel-sponsor video').paused);
   await video.evaluate(node => { window.activeSponsorVideo = node; });
   await page.locator('#nav-manage').click();
   assert.equal(await video.evaluate(node => node === window.activeSponsorVideo), true, 'the same video survives navigation');
   await page.evaluate(() => window.setSponsorVisibility(true));
   await page.waitForFunction(() => document.querySelector('#panel-sponsor video').paused);
   await page.evaluate(() => window.setSponsorVisibility(false));
   await page.waitForFunction(() => !document.querySelector('#panel-sponsor video').paused);
   await page.clock.fastForward(76000);
   await page.locator('html[data-live-paused="idle"]').waitFor();
   await page.waitForFunction(() => document.querySelector('#panel-sponsor video').paused);
   await page.evaluate(() => navigate('#/'));
   assert.equal(await page.locator('#traffic-window').textContent(), 'Paused');
   await page.mouse.move(90, 16);
   await page.waitForFunction(() => !document.querySelector('#panel-sponsor video').paused);
   await page.emulateMedia({ reducedMotion: 'reduce' });
   await page.waitForFunction(() => document.querySelector('#panel-sponsor video').paused);
   await video.dispatchEvent('error');
   await image.waitFor();
   assert.equal(await video.count(), 0);
   assert.equal(await sponsor.locator('.sc-card').count(), 1);

   await page.route('**/api/overview', route => route.fulfill({ status: 401, json: { error: 'expired' } }), { times: 1 });
   await page.evaluate(() => refresh({ force: true }));
   await page.locator('#gate').waitFor();
   await sponsor.waitFor({ state: 'hidden' });
   assert.equal(await sponsor.locator('.sc-card').count(), 0);
   await page.locator('#login-code').fill(fixtureCode);
   await page.locator('#login-form [type=submit]').click();
   await image.waitFor();
   assert.equal(await image.evaluate(node => node === window.firstSponsorMedia), false, 'a new session starts with new media');
   await exerciseMissingSponsor(page, sponsor, width);
  } finally { releaseOverview(); await page.close(); }
 }
}

async function exerciseOverviewTraffic() {
 reset();
 const start = Date.UTC(2026, 0, 10, 12, 5);
 const relativeTimes = [0, 4000, 8000, 20000, 24000];
 state.trafficFixture = {
  sample_times_ms: relativeTimes.map(offset => start + offset),
  rx_history: [0, 4, 9.125, 2, 10],
  tx_history: [2, 3, null, 4.25, 5.5]
 };
 const context = await browser.newContext({ viewport: {width: 1100, height: 820}, locale: 'en-US' });
 const page = watchPage(await context.newPage());
 try {
  await page.clock.setFixedTime(new Date(start + 24000));
  await login(page);
  const plot = page.getByRole('slider', { name: 'Inspect tunnel traffic history' });
  await plot.waitFor();
  const windowLabel = page.locator('#traffic-window');
  assert.equal(await windowLabel.textContent(), 'Live');
  const range = page.getByRole('combobox', { name: 'Traffic history window' });
  assert.equal(await range.inputValue(), '15');
  const latest = page.locator('#traffic-latest');
  assert.equal(await latest.getAttribute('datetime'), new Date(start + 24000).toISOString());
  assert.match(await latest.textContent(), /2026.*[0-9]{2}:[0-9]{2}:[0-9]{2}/);
  const resources = page.getByRole('region', { name: 'System resources' });
  assert.deepEqual(await resources.locator('.m-head span').allTextContents(),
   ['Processor', 'Memory', 'Disk', 'Swap', 'Server download', 'Server upload']);
  for (const [name, rate] of [['Server download', '62.9'], ['Server upload', '33.6']]) {
   const meter = resources.locator('.meter').filter({ hasText: name });
   assert.equal(await meter.locator('b').textContent(), rate);
   assert.equal(await meter.locator('small').textContent(), 'Mb/s');
   assert.ok(await meter.locator('.bars i').last().evaluate(bar => bar.getBoundingClientRect().height > 0));
  }
  assert.equal(await plot.getAttribute('aria-valuemax'), '4');
  assert.equal(await page.locator('#traffic-unit').textContent(), 'Mb/s');
  const rx = await page.locator('#master-rx-line').getAttribute('d');
  const tx = await page.locator('#master-tx-line').getAttribute('d');
  assert.equal((rx.match(/M/g) || []).length, 2, 'a missing sampling interval splits the curve');
  assert.match(rx, / C/, 'measured points are joined with cubic segments');
  assert.equal((tx.match(/M/g) || []).length, 2);
  assert.match(rx, /^M12,/, 'partial timeline must start at trafficLeft (100% width)');
  assert.match(rx, / 576,[0-9.]+\s*$/, 'partial timeline must end at trafficRight (100% width)');
  assert.equal(await page.locator('#master-tx-line').evaluate(el => getComputedStyle(el).strokeDasharray), 'none', 'mirrored upload stroke must be solid');
  assert.equal(await page.locator('#traffic-grid path.zero').getAttribute('d'), 'M0 80H600', 'center zero baseline sits at y=80');
  const mirroredCheck = await page.evaluate(() => {
   const getYs = d => [...d.matchAll(/([0-9.]+),([0-9.]+)/g)].map(m => Number(m[2]));
   return {
    rxMaxY: Math.max(...getYs(document.getElementById('master-rx-line').getAttribute('d'))),
    txMinY: Math.min(...getYs(document.getElementById('master-tx-line').getAttribute('d'))),
   };
  });
  assert.ok(mirroredCheck.rxMaxY <= 80.001, `download curve must stay on/above y=80: ${mirroredCheck.rxMaxY}`);
  assert.ok(mirroredCheck.txMinY >= 79.999, `upload curve must stay on/below y=80: ${mirroredCheck.txMinY}`);
  const xAxis = page.locator('#traffic-x-axis');
  assert.equal(await xAxis.isVisible(), true, 'X-axis ticks must show for multi-sample timelines');
  const xTicks = await xAxis.locator('span:not([hidden])').allTextContents();
  assert.equal(xTicks.length, 5, 'desktop X-axis must render 5 ticks');
  assert.match(xTicks[0], /^\d{2}:\d{2}:\d{2}$/, 'short partial timeline uses HH:MM:SS ticks');
  assert.notEqual(xTicks[0], xTicks[4], 'X-axis ticks must span [domain.start, domain.end]');
  await plot.focus();
  await page.keyboard.press('Home');
  assert.equal(await page.locator('#traffic-rx-value').textContent(), '0 Mb/s');
  await page.keyboard.press('ArrowRight');
  assert.equal(await page.locator('#traffic-time').getAttribute('datetime'), new Date(start + 4000).toISOString());
  assert.equal(await page.locator('#traffic-rx-value').textContent(), '4 Mb/s');
  assert.equal(await page.locator('#traffic-tx-value').textContent(), '3 Mb/s');
  const ringDistances = () => page.evaluate(() => ['rx', 'tx'].map(dir => {
   const path = document.getElementById('master-' + dir + '-line');
   const marker = document.getElementById('traffic-' + dir + '-marker');
   const box = marker.getBoundingClientRect();
   const center = new DOMPoint(box.x + box.width / 2, box.y + box.height / 2)
    .matrixTransform(path.getScreenCTM().inverse());
   const nearest = x => {
    let lo = 0, hi = path.getTotalLength();
    for (let i = 0; i < 24; i++) {
     const middle = (lo + hi) / 2;
     if (path.getPointAtLength(middle).x < x) lo = middle; else hi = middle;
    }
    return [path.getPointAtLength(lo), path.getPointAtLength(hi)];
   };
   // Subpaths jump at gaps. Test both sides of the exact screen coordinate
   // so viewport pixel rounding cannot select the far side of that jump.
   return Math.min(...[center.x - 0.05, center.x, center.x + 0.05]
    .flatMap(nearest).map(point => Math.hypot(point.x - center.x, point.y - center.y)));
  }));
  const assertRingsOnCurves = async () => {
   const distances = await ringDistances();
   assert.ok(distances.every(distance => distance < 0.15),
    `both rings must lie on their measured path (SVG units: ${distances.join(', ')})`);
  };
  await assertRingsOnCurves();
  await page.keyboard.press('ArrowRight');
  assert.equal(await page.locator('#traffic-rx-value').textContent(), '9.1 Mb/s');
  assert.match(await plot.getAttribute('aria-valuetext'), /9\.1 Mb\/s/);
  await page.keyboard.press('ArrowRight');
  assert.equal(await page.locator('#traffic-tx-value').textContent(), '4.3 Mb/s');
  await page.keyboard.press('ArrowLeft');
  assert.equal(await page.locator('#traffic-tx-value').textContent(), '—');
  assert.equal(await page.locator('#traffic-tx-marker').isHidden(), true);
  await page.keyboard.press('Escape');
  assert.equal(await page.locator('#traffic-tooltip').isHidden(), true);
  await plot.blur();
  const bounds = await page.locator('#traffic-frame').boundingBox();
  const card = page.locator('#overview-traffic');
  const before = await card.boundingBox();
  for (const fraction of [.90, .96, .99, 1, .90, 1]) {
   const x = bounds.x + (bounds.width - 1) * fraction;
   await page.mouse.move(x, bounds.y + bounds.height * .5);
   await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => resolve())));
   const tip = await page.locator('#traffic-tooltip').boundingBox();
   assert.ok(tip && tip.x >= before.x && tip.x + tip.width <= x, 'tooltip must flip inside the plot');
   assert.equal((await card.boundingBox()).width, before.width);
   assert.ok(await card.evaluate(node => node.scrollWidth <= node.clientWidth));
  }
  assert.equal(await page.locator('#traffic-time').getAttribute('datetime'), new Date(start + 24000).toISOString());
  assert.equal(await page.locator('#traffic-cursor').isVisible(), true);
  await page.waitForTimeout(140);
  await assertRingsOnCurves();
  await page.mouse.move(8, 8);
  assert.equal(await page.locator('#traffic-tooltip').isHidden(), true);

  const pushSample = async (rxVal = 7.25, txVal = 5) => {
   const fixture = state.trafficFixture;
   const next = fixture.sample_times_ms.at(-1) + 4000;
   fixture.sample_times_ms.push(next);
   fixture.rx_history.push(rxVal);
   fixture.tx_history.push(txVal);
   await page.clock.setFixedTime(new Date(next));
   await page.evaluate(() => refresh({ force: true }));
  };
  const layer = page.locator('#traffic-layer');
  // Partial timeline growth stretches across 100% width without horizontal WAAPI panning.
  await pushSample();
  assert.equal(await layer.evaluate(el => el.getAnimations().length), 0, 'partial growth morphs curves instead of sliding a rolling window');
  await page.getByRole('tab', {name: 'Tunnels', exact: true}).click();
  await page.getByRole('tab', {name: 'Overview', exact: true}).click();
  const partialRx = await page.locator('#master-rx-line').getAttribute('d');
  assert.match(partialRx, /^M12,/, 'grown partial timeline still starts at trafficLeft');
  assert.match(partialRx, / 576,[0-9.]+\s*$/, 'grown partial timeline still ends at trafficRight');

  // Full rolling 15m window uses compositor transform slide (~750ms ease-out).
  const fullStart = start;
  const fullTimes = [];
  const fullRx = [];
  const fullTx = [];
  for (let offset = 0; offset <= 900000; offset += 4000) {
   fullTimes.push(fullStart + offset);
   fullRx.push(4 + (offset % 16000) / 4000);
   fullTx.push(2 + (offset % 12000) / 4000);
  }
  state.trafficFixture = { sample_times_ms: fullTimes, rx_history: fullRx, tx_history: fullTx };
  await page.clock.setFixedTime(new Date(fullTimes.at(-1)));
  await page.evaluate(() => refresh({ force: true }));
  await pushSample();
  const properties = await layer.evaluate(el => el.getAnimations().flatMap(animation =>
   animation.effect.getKeyframes().map(frame =>
    Object.keys(frame).filter(key => !['offset','computedOffset','easing','composite'].includes(key))
   )
  ));
  assert.deepEqual(properties, [['transform'], ['transform']], 'a new sample slides only the chart layer');
  const motion = await layer.evaluate(el => {
   const animation = el.getAnimations()[0];
   const duration = animation.effect.getComputedTiming().duration;
   const originalTime = animation.currentTime;
   animation.pause();
   const offsets = [0, duration / 2, duration].map(time => {
    animation.currentTime = time;
    return new DOMMatrix(getComputedStyle(el).transform).m41;
   });
   animation.currentTime = originalTime;
   animation.play();
   return {duration, offsets, width:el.clientWidth};
  });
  const [firstOffset, middleOffset, lastOffset] = motion.offsets;
  assert.ok(motion.duration > 0 && motion.duration <= 750 &&
   firstOffset > middleOffset && middleOffset > 0 && Math.abs(lastOffset) < 0.1 &&
   firstOffset <= motion.width * (4000 / 900000) + 0.1,
  `the wave must settle smoothly within one sampling step: ${JSON.stringify(motion)}`);
  if (process.env.CTUNNEL_CHART_MEASURE) {
   const cdp = await context.newCDPSession(page);
   await cdp.send('Performance.enable');
   const metrics = async () => Object.fromEntries((await cdp.send('Performance.getMetrics')).metrics.map(({name,value}) => [name,value]));
   const before = await metrics();
   const trace = await layer.evaluate(el => new Promise(resolve => {
    const animation = el.getAnimations()[0], timestamps = [];
    function frame(time) {
     timestamps.push(time);
     if (timestamps.length === 48) {
      resolve({ elapsed: time - timestamps[0], frames: timestamps.length - 1, animation: animation.playState });
     } else requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
   }));
   const after = await metrics();
   console.log(`Traffic layer: ${(trace.frames * 1000 / trace.elapsed).toFixed(1)} fps, ${after.LayoutCount - before.LayoutCount} layouts, ${trace.animation}`);
  }
  await page.getByRole('tab', {name: 'Tunnels', exact: true}).click();
  assert.equal(await layer.evaluate(el => el.getAnimations().length), 0);
  await page.getByRole('tab', {name: 'Overview', exact: true}).click();
  await pushSample();
  await page.evaluate(() => {
   Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
   document.dispatchEvent(new Event('visibilitychange'));
  });
  assert.equal(await layer.evaluate(el => el.getAnimations().length), 0, 'hidden tab must immediately cancel traffic animations');
  await page.evaluate(() => {
   Object.defineProperty(document, 'hidden', { configurable: true, get: () => false });
   document.dispatchEvent(new Event('visibilitychange'));
  });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await pushSample();
  assert.equal(await layer.evaluate(el => el.getAnimations().length), 0);

  const phone = watchPage(await browser.newPage({
   viewport: {width: 390, height: 844}, hasTouch: true, reducedMotion: 'reduce', locale: 'en-US'
  }));
  try {
   await login(phone);
   const frame = phone.locator('#traffic-frame');
   await frame.scrollIntoViewIfNeeded();
   const mobileCheck = await phone.evaluate(() => {
    const visibleTicks = [...document.querySelectorAll('#traffic-x-axis span')]
     .filter(span => !span.hidden && getComputedStyle(span).display !== 'none').length;
    return { visibleTicks, overflow: document.documentElement.scrollWidth > innerWidth + 1 };
   });
   assert.equal(mobileCheck.visibleTicks, 3, 'narrow mobile X-axis shows start/mid/end ticks');
   assert.equal(mobileCheck.overflow, false, 'narrow mobile view has zero horizontal overflow');
   const box = await frame.boundingBox();
   await phone.touchscreen.tap(box.x + box.width * .96, box.y + box.height * .5);
   assert.equal(await phone.locator('#traffic-time').getAttribute('datetime'),
    new Date(state.trafficFixture.sample_times_ms.at(-1)).toISOString());
  } finally { await phone.close(); }
  await plot.focus();
  await page.keyboard.press('End');
  const selected = Date.parse(await page.locator('#traffic-time').getAttribute('datetime'));
  await pushSample();
  await page.keyboard.press('End');
  assert.equal(Date.parse(await page.locator('#traffic-time').getAttribute('datetime')), selected + 4000);
  await page.clock.setFixedTime(new Date(selected + 120000));
  await page.evaluate(() => refresh({ force: true }));
  assert.equal(await windowLabel.textContent(), 'Stale');
  await page.evaluate(() => {
   Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
   document.dispatchEvent(new Event('visibilitychange'));
  });
  assert.equal(await windowLabel.textContent(), 'Paused');
  await page.evaluate(() => {
   Object.defineProperty(document, 'hidden', { get: () => false });
   document.dispatchEvent(new Event('visibilitychange'));
  });
  state.trafficFixture = { sample_times_ms: [selected], rx_history: [0.9], tx_history: [0.1] };
  await page.evaluate(() => refresh({ force: true }));
  assert.equal(await page.locator('#traffic-unit').textContent(), 'kb/s');
  assert.deepEqual(await page.locator('#traffic-ticks span').allTextContents(), ['1,000', '500', '0', '500', '1,000']);
  const singleRx = await page.locator('#master-rx-line').getAttribute('d');
  assert.match(singleRx, /^M12,([0-9.]+) L576,\1$/, 'single sample renders a full-width flat baseline');
  assert.equal(await xAxis.getAttribute('data-single'), 'true');
  assert.equal(await xAxis.locator('span:not([hidden])').count(), 1, 'single sample shows one timestamp tick');
  await plot.focus();
  await page.keyboard.press('End');
  await assertRingsOnCurves();
  await plot.blur();
  for (const minutes of ['360', '720', '1440', '10080', '43200', '15']) {
   const url = '/api/overview' + (minutes === '15' ? '' : '?traffic=' + minutes);
   await Promise.all([page.waitForResponse(r => r.url().endsWith(url)), range.selectOption(minutes)]);
   await latest.waitFor();
   assert.equal(await page.evaluate(() => localStorage.getItem('ct-traffic-minutes')), minutes);
   assert.equal(await latest.getAttribute('datetime'), new Date(selected).toISOString());
  }
  state.trafficFixture = { sample_times_ms: [], rx_history: [], tx_history: [] };
  await page.evaluate(() => refresh({ force: true }));
  assert.equal(await windowLabel.textContent(), 'Awaiting samples');
  assert.equal(await plot.getAttribute('aria-disabled'), 'true');
  assert.equal(await xAxis.isHidden(), true, 'X-axis hides when there are zero samples');
 } finally { await context.close(); }
}

async function exerciseLivePause() {
 reset();
 state.listener = true;
 const page = watchPage(await browser.newPage({ locale: 'fa-IR' }));
 const base = `http://panel.test:${port}${state.path}`;
 const now = new Date('2026-01-01T00:00:00Z');
 const overviewPath = '/api/overview';
 const listenerPath = '/api/linktest/server';
 let overviewReads = 0, listenerReads = 0;
 let releaseOverview;
 const status = page.locator('#sync-status');
 const paused = 'به‌روزرسانی زنده متوقف است';
 const ready = () => status.filter({ hasText: /^به‌روزرسانی (?!زنده متوقف)/ }).waitFor();
 const setHidden = hidden => page.evaluate(value => window.setFixtureVisibility(value), hidden);
 const expectRead = (path, action) => Promise.all([
  page.waitForResponse(response => new URL(response.url()).pathname === state.path + path),
  action()
 ]);
 try {
  await page.clock.install({ time: now });
  await page.clock.pauseAt(new Date(now.getTime() + 60000));
  await page.addInitScript(() => {
   let hidden = true;
   Object.defineProperties(document, {
    hidden: { get: () => hidden },
    visibilityState: { get: () => hidden ? 'hidden' : 'visible' }
   });
   window.setFixtureVisibility = value => {
    hidden = value;
    document.dispatchEvent(new Event('visibilitychange'));
   };
  });
  await page.context().addCookies([{
   name: sessionName('panel.test:' + port), value: 'fixture', url: base + '/'
  }]);
  page.on('request', request => {
   const path = new URL(request.url()).pathname;
   if (path === state.path + overviewPath) overviewReads++;
   if (path === state.path + listenerPath) listenerReads++;
  });
  await page.goto(base + '/#/test');
  await page.locator('#app').waitFor();
  assert.equal(await status.textContent(), paused);
  assert.equal(overviewReads, 1, 'hidden startup may fetch the authenticated shell once');
  assert.equal(listenerReads, 0, 'hidden startup should not start listener updates');
  await page.clock.fastForward(80000);
  assert.equal(overviewReads, 1, 'hidden panels should not poll');

  await expectRead(listenerPath, () => setHidden(false));
  await ready();
  assert.equal(overviewReads, 2);
  assert.equal(listenerReads, 1);
  await page.mouse.move(210, 30);
  await page.clock.fastForward(74000);
  assert.equal(await page.locator('html').getAttribute('data-live-paused'), null);
  await page.clock.fastForward(1000);
  await status.filter({ hasText: paused + ' · عدم فعالیت' }).waitFor();
  assert.equal(await page.locator('html').getAttribute('data-live-paused'), 'idle');
  const beforeIdle = [overviewReads, listenerReads];
  await page.clock.fastForward(16000);
  assert.deepEqual([overviewReads, listenerReads], beforeIdle, 'idle panels should not poll');

  await expectRead(listenerPath, () => page.keyboard.press('Shift'));
  await ready();
  assert.deepEqual([overviewReads, listenerReads], beforeIdle.map(count => count + 1));

  const held = new Promise(resolve => { state.onOverviewHeld = resolve; });
  state.holdOverview = true;
  await page.clock.fastForward(4000);
  await held;
  releaseOverview = state.releaseOverview;
  const beforeResume = overviewReads;
  const cancelled = page.waitForEvent('requestfailed', request =>
   new URL(request.url()).pathname === state.path + overviewPath && /aborted/i.test(request.failure()?.errorText || '')
  );
  await setHidden(true);
  await status.filter({ hasText: paused }).waitFor();
  await cancelled;
  state.tunnels.push(makeTunnel({}));
  await expectRead(overviewPath, async () => {
   await setHidden(false);
   await setHidden(false);
  });
  await ready();
  assert.equal(overviewReads, beforeResume + 1, 'resume should read fresh data while the old response is still blocked');
  await page.locator('#nav-tunnels').click();
  await page.locator('#tunnels article').filter({ hasText: 't1' }).waitFor();
  releaseOverview();
  releaseOverview = null;
  await page.clock.fastForward(3900);
  assert.equal(overviewReads, beforeResume + 1, 'resume should not leave duplicate timers');
  await expectRead(overviewPath, () => page.clock.fastForward(100));
  assert.equal(overviewReads, beforeResume + 2);
 } finally {
  if (releaseOverview) releaseOverview();
  await page.close();
 }
}

async function exercisePageScroll() {
 reset();
 for (let i = 0; i < 20; i++) state.tunnels.push(makeTunnel({}));
 const failures = [];
 for (const viewport of [{ width: 1440, height: 900 }, { width: 390, height: 844 }]) {
  const page = watchPage(await browser.newPage({ viewport }));
  try {
   await login(page);
   await page.getByRole('tab', { name: 'Tunnels', exact: true }).click();
   await page.locator('#tunnels article').first().waitFor();
   await page.locator('#view-tunnels').evaluate(section =>
    Promise.allSettled(section.getAnimations().map(animation => animation.finished)));
   await page.locator('#panel-sponsor .sc-media.ready').waitFor();
   const positions = () => page.evaluate(() => {
    const panelElements = {
     header: 'header', sidebar: '.rail', navigation: 'nav[role="tablist"]',
     status: '#sync-status', sponsor: '#panel-sponsor .sc-card', toolbar: '#t-toolbar'
    };
    return Object.fromEntries(Object.entries(panelElements).map(([name, selector]) =>
     [name, document.querySelector(selector).getBoundingClientRect().bottom]));
   });
   await page.evaluate(() => window.scrollTo({ top: 0, behavior: 'instant' }));
   const before = await positions();
   const target = Math.ceil(Math.max(...Object.values(before))) + 24;
   const distance = await page.evaluate(top => {
    window.scrollTo({ top, behavior: 'instant' });
    return scrollY;
   }, target);
   assert.equal(distance, target, 'The tunnel list should extend beyond the controls');
   const after = await positions();
   if (viewport.width > 850) {
    const rail = await page.locator('.rail').evaluate(node => ({
     top: node.getBoundingClientRect().top, overflow: node.scrollHeight - node.clientHeight
    }));
    assert.ok(rail.top >= 0 && rail.top < 24, 'desktop rail should stay near the top');
    assert.equal(rail.overflow, 0, 'the sponsor must fit without an inner scrollbar');
   }
   for (const [name, bottom] of Object.entries(after)) {
    if (viewport.width > 850 && ['sidebar', 'navigation', 'status', 'sponsor'].includes(name)) {
     assert.ok(bottom > 0 && bottom <= viewport.height, name + ' should remain visible on desktop');
     assert.ok(Math.abs((before.sidebar - before[name]) - (after.sidebar - bottom)) < 1);
    } else if (Math.abs(before[name] - distance - bottom) >= 1) {
     failures.push(`${name} stayed in place at ${viewport.width}px (bottom after scroll: ${bottom}px)`);
    }
   }
  } finally { await page.close(); }
 }
 assert.deepEqual(failures, [], 'Header, toolbar and mobile navigation should scroll with the page');
}

try {
 await exerciseTunnelTelemetry();
 await exerciseRecordedTraffic();
 await exerciseLoadingFeedback();
 await exerciseSharedSponsor();
 await exerciseOverviewTraffic();
 await exerciseLivePause();
 await exercisePageScroll();
 reset();
 const page = watchPage(await browser.newPage({ viewport: { width: 1440, height: 1000 } }));
 // Reproduce the legacy Secure-cookie collision on a non-loopback hostname.
 await page.context().addCookies([{ name: 'ct_session', value: 'old-secure-session', domain: 'panel.test', path: '/', secure: true, httpOnly: true, sameSite: 'Strict' }]);
 state.legacyCookie = true;
 await page.goto(`http://panel.test:${port}${state.path}/`);
 assert.equal(await page.locator('#login-version').textContent(), 'v' + displayVersion);
 assert.match(await page.locator('#login-connection').textContent(), /HTTP/i);
 await page.getByLabel('Login code', { exact: true }).fill('incorrect-fixture-code');
 let resumeLogin;
 const heldLogin = new Promise(resolve => { resumeLogin = resolve; });
 await page.route('**/api/login', async r => { await heldLogin; await r.continue(); }, { times: 1 });
 await page.getByRole('button', { name: 'Log in', exact: true }).click();
 const signingIn = page.getByRole('button', {name: 'Signing in…'});
 assert.equal(await signingIn.isDisabled(), true);
 resumeLogin();
 await page.locator('#login-error').filter({hasText: 'Wrong login code'}).waitFor();
 await page.getByLabel('Login code', { exact: true }).fill(fixtureCode);
 await page.getByRole('button', { name: 'Log in', exact: true }).click();
 await page.locator('#login-error').filter({ hasText: 'Session expired' }).waitFor({ state: 'visible' });
 assert.equal(await page.getByRole('button', { name: 'New tunnel', exact: true }).isVisible(), false);
 state.legacyCookie = false;
 // Login must succeed with that cookie still present and a stale overview in flight.
 await login(page, true);
 await page.locator('#update-pill').waitFor({ state: 'visible' });
 assert.ok((await page.locator('#update-pill').textContent()).includes(fixtureNextVersion));
 await page.locator('#update-pill').click();
 await page.locator('#dlg-update').waitFor({ state: 'visible' });
 assert.equal(await page.locator('#u-current').textContent(), displayVersion);
 assert.match(await page.locator('#u-command').inputValue(), /install\.sh/);
 await page.locator('#dlg-update .dfoot [data-close]').click();
 await page.waitForFunction(() => location.hash === '#/');
 assert.ok((await page.locator('#master-rx-line').getAttribute('d'))?.length > 0);
 await page.screenshot({ path: 'test-results/panel-overview.png', fullPage: true });
 // Health check opens over Manage from its overview tile and returns there.
 await page.getByRole('button', { name: /Health check/ }).first().click();
 await page.locator('#dlg-health .hrow').nth(1).waitFor();
 assert.match(await page.locator('#health-body').textContent(), /Live Log if it stops/);
 assert.equal(await page.evaluate(() => location.hash), '#/health');
 await page.keyboard.press('Escape');
 await page.waitForFunction(() => location.hash === '#/');
 await page.getByRole('tab', { name: 'Tunnels', exact: true }).click();
 await page.getByRole('button', { name: 'New tunnel', exact: true }).click();
 await page.locator('[data-tmode="0"]').click();
 await page.getByLabel('Kharej server IP', { exact: true }).fill('203.0.113.8');
 await page.locator('#dlg-new summary').click();
 await page.getByLabel('MTU', { exact: true }).fill('1');
 await page.locator('#create-form [type=submit]').click();
 await page.locator('#create-error').waitFor({ state: 'visible' }); assert.equal(state.createCalls, 0);
 const localAlternates = page.locator('#f-local-alts');
 const remoteAlternates = page.locator('#f-remote-alts');
 await localAlternates.fill('192.0.2.20, 192.0.2.21');
 await remoteAlternates.fill('198.51.100.20  198.51.100.21');
 await page.getByLabel('MTU', { exact: true }).fill('1400');
 await page.locator('#create-form [type=submit]').click();
 await page.locator('#dlg-link').waitFor({ state: 'visible' });
 assert.equal(state.createCalls, 1); assert.equal(state.lastCreate.mtu, 1400); assert.equal(state.lastCreate.remote_ip, '203.0.113.8');
 assert.deepEqual(state.lastCreate.local_alternates, ['192.0.2.20', '192.0.2.21']);
 assert.deepEqual(state.lastCreate.remote_alternates, ['198.51.100.20', '198.51.100.21']);
 await page.locator('#dlg-link .dfoot [data-close]').click();
 await openTunnelEditor(page);
 assert.equal(await page.evaluate(() => location.hash), '#/t/t1/edit');
 assert.equal(await localAlternates.inputValue(), '192.0.2.20, 192.0.2.21');
 assert.equal(await remoteAlternates.inputValue(), '198.51.100.20, 198.51.100.21');
 const advanced = page.locator('#dlg-new details').filter({ has: localAlternates });
 if (!(await advanced.evaluate(details => details.open))) await advanced.locator('summary').click();
 await remoteAlternates.fill('198.51.100.22, 198.51.100.23');
 await page.getByLabel('MTU', { exact: true }).fill('1300');
 await page.locator('#create-form [type=submit]').click();
 await page.locator('#dlg-link').waitFor({ state: 'visible' });
 assert.equal(state.updateCalls, 1); assert.equal(state.lastUpdate.mtu, 1300);
 assert.deepEqual(state.lastUpdate.local_alternates, ['192.0.2.20', '192.0.2.21']);
 assert.deepEqual(state.lastUpdate.remote_alternates, ['198.51.100.22', '198.51.100.23']);
 await page.locator('#dlg-link .dfoot [data-close]').click();
 // Live log: routed per tunnel, lines coloured by level, filterable.
 await page.locator('#tunnels article.tun').first().locator('.tun-btn[data-act="logs"]').click();
 await page.locator('#log-list li.err').waitFor();
 assert.equal(await page.evaluate(() => location.hash), '#/t/t1/logs');
 await page.locator('#log-filter').fill('tunnel t1 up');
 assert.equal(await page.locator('#log-list li').count(), 1);
 await page.locator('#dlg-logs .dfoot [data-close]').click();
 await page.waitForFunction(() => location.hash === '#/tunnels');
 // Stop asks first, then the card shows Stopped and offers Start.
 await openCardMenuItem(page.locator('#tunnels article.tun').first(), 'Stop');
 await page.locator('#c-ok').click();
 await page.locator('#tunnels .tun .state').filter({ hasText: 'Stopped' }).waitFor();
 assert.equal(state.stopCalls, 1);
 await openCardMenuItem(page.locator('#tunnels article.tun').first(), 'Start');
 await page.locator('#tunnels .tun .state').filter({ hasText: 'Connected' }).waitFor();
 assert.equal(state.startCalls, 1);
 await page.locator('[data-filter="up"]').click();
 assert.equal(await page.locator('#tunnels .tun').count(), 1);
 await page.locator('[data-filter="down"]').click();
 assert.equal(await page.locator('#tunnels .tun').count(), 0);
 await page.locator('[data-filter="all"]').click();
 await page.locator('#t-search').fill('t1');
 assert.equal(await page.locator('#tunnels .tun').count(), 1);
 await page.locator('#t-search').fill('no-such-tunnel');
 assert.equal(await page.locator('#tunnels .tun').count(), 0);
 await page.locator('#t-search').fill('');
 await page.screenshot({ path: 'test-results/panel-desktop.png', fullPage: true });
 await page.setViewportSize({ width: 375, height: 812 });
 assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
 assert.equal(await page.locator('#tunnels .tun').evaluate(e => e.scrollWidth <= e.clientWidth), true);
 await page.getByRole('tab', { name: 'Connection test', exact: true }).click();
 await page.getByRole('button', { name: 'Start listener', exact: true }).click();
 await page.locator('#t-iran-link').waitFor({ state: 'visible' });
 assert.match(await page.locator('#t-iran-link').inputValue(), /^ctunnel-test:\/\//);
 assert.equal(state.listener, true);
 await page.getByRole('button', { name: 'Stop listener', exact: true }).click();
 await page.locator('#t-iran-status').waitFor({ state: 'hidden' });
 await page.getByRole('tab', { name: /Kharej/ }).click();
 assert.deepEqual(await page.locator('[data-scope] b').allTextContents(), ['All Methods', 'Select Methods']);
 await page.locator('#t-link').fill('ctunnel-test://fixture');
 await page.getByRole('button', { name: 'Run connection test', exact: true }).click();
 await page.getByRole('button', { name: /^Deploy Best Direct \(/ }).waitFor();
 await page.getByRole('button', { name: 'Deploy Best Reverse (rev+game-udp)', exact: true }).waitFor();
 const partial = page.locator('#t-job-progress tbody tr').filter({ hasText: 'fixture-partial' });
 assert.match(await partial.textContent(), /PARTIAL.*Failed.*80.0 M/);
 const echo = page.locator('#t-job-progress tbody tr').filter({ hasText: 'fixture-echo' });
 assert.match(await echo.textContent(), /ECHO ONLY.*Not measured.*Not measured/);
 await page.locator('#t-secret').fill('fixture-secret');
 await page.getByRole('button', { name: /^Deploy Best Direct \(/ }).click();
 await page.locator('#dlg-link').waitFor({ state: 'visible' }); assert.equal(state.deployCalls, 1); assert.equal(state.jobStarted, true);
 await page.locator('#dlg-link .dfoot [data-close]').click();
 await page.screenshot({ path: 'test-results/panel-mobile.png', fullPage: true });
 // Restore posts the parsed backup after a confirmation.
 await page.getByRole('tab', { name: 'Manage', exact: true }).click();
 const openProxy = page.getByRole('button', { name: 'Configure proxy', exact: true });
 const proxyDialog = page.getByRole('dialog', { name: 'Built-in proxy', exact: true });
 await openProxy.click();
 await proxyDialog.waitFor();
 const proxyScope = proxyDialog.getByLabel('Listen on', { exact: true });
 const proxyPort = proxyDialog.getByLabel('Port', { exact: true });
 const proxyPassword = proxyDialog.getByLabel('Password', { exact: true });
 const saveProxy = proxyDialog.getByRole('button', { name: 'Save proxy' });
 assert.equal(await proxyScope.inputValue(), 'loopback');
 assert.match(await proxyScope.evaluate(e => document.getElementById(e.getAttribute('aria-describedby')).textContent), /TUN forwarding/);
 await saveProxy.click();
 assert.match(await proxyDialog.getByRole('alert').textContent(), /whole port number/);
 assert.equal(await proxyPort.evaluate(e => e === document.activeElement), true);
 assert.equal(state.proxySaves, undefined);
 await proxyPort.fill('10800');
 assert.match(await proxyDialog.locator('#px-hint').textContent(), /10800=10800.*same port at both ends/);
 await proxyScope.selectOption('tunnel');
 await proxyDialog.getByLabel('Username', { exact: true }).fill('example-proxy-user');
 await proxyPassword.fill('fixture-proxy-password');
 assert.equal(await proxyDialog.evaluate(e => e.scrollWidth <= e.clientWidth), true);
 await saveProxy.click();
 await proxyDialog.waitFor({ state: 'hidden' });
 assert.equal(state.proxy.bind_scope, 'tunnel');
 assert.equal(state.proxy.has_password, true);
 assert.match(await page.locator('#px-summary').textContent(), /Loopback and tunnel IPs/);
 await openProxy.click();
 await proxyDialog.waitFor();
 assert.equal(await proxyScope.inputValue(), 'tunnel');
 assert.equal(await proxyPassword.inputValue(), '');
 await proxyDialog.getByLabel('Proxy', { exact: true }).selectOption('0');
 assert.equal(await proxyScope.isDisabled(), true);
 await saveProxy.click();
 await proxyDialog.waitFor({ state: 'hidden' });
 assert.equal(state.proxy.enabled, false);
 assert.match(await page.locator('#btn-backup').getAttribute('href'), /\/api\/backup$/);
 await page.locator('#restore-file').setInputFiles({ name: 'b.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify({ format: 'ctunnel-backup/1', tunnels: [{ name: 'r1', role: 'iran', method: 'gre', remote_ip: '203.0.113.9' }] })) });
 await page.locator('#c-ok').click();
 await page.locator('#toast').filter({ hasText: '1 created' }).waitFor();
 assert.equal(state.restoreCalls, 1); assert.equal(state.lastRestore.tunnels[0].name, 'r1');
 await page.setViewportSize({ width: 1280, height: 900 });
 await page.getByRole('button', { name: 'Open settings', exact: true }).click();
 await page.locator('#dlg-settings').screenshot({ path: 'test-results/panel-settings.png' });
 const basePath = page.getByLabel('Base path', { exact: true });
 await basePath.fill('/invalid!path');
 assert.equal(await basePath.evaluate(input => input.validity.patternMismatch), true);
 await basePath.fill('/panel-changed');
 assert.equal(await basePath.evaluate(input => input.checkValidity()), true);
 // Resume polling after the fixture changes the base path, before it replies.
 state.afterSettingsMove = () => page.evaluate(async () => {
  document.dispatchEvent(new Event('visibilitychange'));
  await refresh({force:true});
 });
 await page.getByRole('button', { name: 'Save settings', exact: true }).click();
 await page.waitForURL(`http://panel.test:${port}/panel-changed/`);
 assert.equal(state.path, '/panel-changed');
 await page.close();
 reset(); state.failStart = true;
 const retryPage = watchPage(await browser.newPage()); await login(retryPage);
 await retryPage.getByRole('tab', { name: 'Tunnels', exact: true }).click();
 await retryPage.getByRole('button', { name: 'New tunnel', exact: true }).click();
 await retryPage.getByLabel('Kharej server IP', { exact: true }).fill('203.0.113.8');
 await retryPage.locator('#create-form [type=submit]').click();
 await retryPage.getByRole('button', { name: 'Retry start', exact: true }).waitFor();
 await retryPage.getByRole('button', { name: 'Retry start', exact: true }).click();
 await retryPage.locator('#dlg-link').waitFor({ state: 'visible' });
 assert.equal(state.createCalls, 1); assert.equal(state.restartCalls, 1);
 await retryPage.close();
 reset(); state.awaitPeer = true;
 const streamPage = watchPage(await browser.newPage({ viewport: { width: 360, height: 812 } }));
 await login(streamPage);
 await streamPage.getByRole('tab', { name: 'Tunnels', exact: true }).click();
 await streamPage.getByRole('button', { name: 'New tunnel', exact: true }).click();
 await streamPage.locator('#dlg-new').waitFor({ state: 'visible' });
 const streamTLS = streamPage.getByLabel('Stream encryption', { exact: true });
 const realClientIP = streamPage.getByLabel('Send Real Client IP', { exact: true });
 assert.equal(await realClientIP.isVisible(), false);
 const streamEdge = streamPage.getByLabel('WSS reverse proxy (optional)', { exact: true });
 const streamPadding = streamPage.getByLabel('Encrypted padding (0–256 bytes)', { exact: true });
 const streamJitter = streamPage.getByLabel('Optional handshake jitter (0–25 ms)', { exact: true });
 assert.equal(await streamTLS.isVisible(), true); // Reverse GRE uses a TCP carrier.
 assert.equal(await streamTLS.isChecked(), false);
 await streamPage.locator('[data-tmode="0"]').click();
 assert.equal(await streamTLS.isVisible(), false); // Direct GRE with AUTO is raw.
 await streamPage.locator('[data-prof="turbo"]').click();
 assert.equal(await streamTLS.isVisible(), true);
 assert.equal(await streamPage.locator('#proto-grid .proto-card').count(), 11);
 for (const name of ['tcp', 'ws', 'wsmux', 'wss', 'wssmux', 'quic-datagram', 'atlas']) {
  assert.equal(await streamPage.locator('#f-method option[value="' + name + '"]').isDisabled(), true);
  assert.equal(await streamPage.locator('#f-backup option[value="' + name + '"]').isDisabled(), true);
 }
 await streamPage.locator('[data-tmode="1"]').click();
 const searchProtocol = streamPage.getByRole('searchbox', { name: 'Search protocol' });
 const selectedProtocol = await streamPage.locator('#f-method').inputValue();
 await searchProtocol.fill('not-a-protocol');
 assert.equal(await streamPage.getByText('No matching protocols').isVisible(), true);
 await streamPage.getByRole('button', { name: 'Clear protocol filters' }).click();
 assert.equal(await searchProtocol.inputValue(), '');
 assert.equal(await streamPage.locator('#f-method').inputValue(), selectedProtocol);
 assert.equal(await streamPage.locator('#proto-grid .proto-card').count(), 19);
 await streamPage.locator('#proto-tabs .original').click();
 assert.deepEqual(await streamPage.locator('#proto-grid code').allTextContents(), ['atlas','helios']);
 await streamPage.getByRole('button', {name:'Layer 4 (Port Fwd)', exact:true}).click();
 for (const term of ['WebSocket', 'وب‌سوکت', 'وب سوکت']) {
  await searchProtocol.fill(term);
  assert.deepEqual(await streamPage.locator('.proto-card code').allTextContents(), ['ws','wsmux','wss','wssmux']);
 }
 await searchProtocol.fill('');
 await streamPage.locator('.proto-card').filter({ has: streamPage.locator('code', { hasText: /^wss$/ }) }).click();
 assert.equal(await realClientIP.isChecked(), false);
 await realClientIP.check();
 await streamTLS.focus();
 await streamPage.keyboard.press('Space');
 assert.equal(await streamTLS.isChecked(), true);
 assert.match(await streamPage.locator('#stream-help').textContent(), /authenticated encryption after the HTTP Upgrade/);
 await streamEdge.fill('edge.example.com:443');
 await streamPadding.fill('256');
 await streamJitter.fill('25');
 assert.match(await streamJitter.getAttribute('aria-describedby'), /stream-cost/);
 assert.match(await streamPage.locator('#stream-cost').textContent(), /loopback benchmark.*18–21 ms/);
 assert.equal(await streamPage.locator('#dlg-new').evaluate(e => e.scrollWidth <= e.clientWidth), true);
 await streamPage.locator('#f-role').selectOption('kharej');
 await streamPage.getByLabel('Iran server IP', { exact: true }).fill('203.0.113.8');
 await streamPage.locator('#f-token').fill('fixture-token');
 await streamPage.locator('#f-l4port').fill('3081');
 await streamPage.locator('#create-form [type=submit]').click();
 await streamPage.getByRole('heading', { name: 'Waiting for listener setup link' }).waitFor();
 assert.match(await streamPage.locator('#d-link-help').textContent(), /back here to verify its fingerprint/);
 assert.match(await streamPage.locator('#toast').textContent(), /Tunnel saved. Waiting/);
 assert.equal(state.lastCreate.stream_tls, true);
 assert.equal(state.lastCreate.reverse, true);
 assert.equal(Object.hasOwn(state.lastCreate, 'direct_l4'), false);
 assert.equal(state.lastCreate.send_real_client_ip, true);
 assert.equal(state.lastCreate.stream_edge, 'edge.example.com:443');
 assert.equal(state.lastCreate.stream_padding, 256);
 assert.equal(state.lastCreate.stream_jitter_ms, 25);
 assert.equal(Object.hasOwn(state.lastCreate, 'stream_pin'), false);
 await streamPage.locator('#dlg-link .dfoot [data-close]').click();
 await streamPage.locator('#tunnels .tun .state').filter({ hasText: 'Waiting for listener link' }).waitFor();
 await streamPage.locator('#tunnels .tun .tun-more-btn').first().click();
 await streamPage.locator('#tunnels .tun .tun-more.on').waitFor({ state: 'visible' });
 assert.equal(await streamPage.getByRole('menuitem', { name: 'Restart', exact: true }).isVisible(), false);
 await streamPage.keyboard.press('Escape');
 assert.equal(await streamPage.locator('#tunnels .tun').evaluate(e => e.scrollWidth <= e.clientWidth), true);
 await streamPage.getByRole('button', { name: 'Add from link', exact: true }).click();
 await streamPage.getByLabel('Setup link', { exact: true }).fill('ctunnel://listener-return');
 await streamPage.locator('#import-form [type=submit]').click();
 await streamPage.getByRole('heading', { name: 'Setup link for t1' }).waitFor();
 await streamPage.locator('#dlg-link .dfoot [data-close]').click();
 await streamPage.locator('#tunnels .tun .state').filter({ hasText: 'Connected' }).waitFor();
 await openTunnelEditor(streamPage);
 assert.equal(await streamTLS.isChecked(), true);
 assert.equal(await streamEdge.inputValue(), 'edge.example.com:443');
 await streamPage.locator('.proto-card').filter({ has: streamPage.locator('code', { hasText: /^tcp$/ }) }).click();
 assert.equal(await streamEdge.isVisible(), false);
 const chunkVariation = streamPage.getByLabel('Early TCP chunk variation (0–256)', { exact: true });
 assert.equal(await chunkVariation.inputValue(), '256');
 assert.match(await streamPage.locator('#stream-help').textContent(), /TLS 1\.3 and can split early writes into bounded chunks/);
 await streamPage.locator('#create-form [type=submit]').click();
 await streamPage.getByRole('heading', { name: 'Setup link for t1' }).waitFor();
 assert.equal(state.lastUpdate.stream_tls, true);
 assert.equal(Object.hasOwn(state.lastUpdate, 'stream_edge'), false);
 assert.equal(Object.hasOwn(state.lastUpdate, 'stream_pin'), false);
 await streamPage.locator('#dlg-link .dfoot [data-close]').click();
 await openTunnelEditor(streamPage);
 assert.equal(await realClientIP.isChecked(), true);
 await realClientIP.uncheck();
 await streamTLS.uncheck();
 assert.equal(await chunkVariation.isVisible(), false);
 await streamPage.locator('#create-form [type=submit]').click();
 await streamPage.getByRole('heading', { name: 'Setup link for t1' }).waitFor();
 assert.equal(state.lastUpdate.send_real_client_ip, false);
 assert.equal(state.lastUpdate.stream_tls, false);
 assert.equal(Object.hasOwn(state.lastUpdate, 'stream_padding'), false);
 assert.equal(Object.hasOwn(state.lastUpdate, 'stream_jitter_ms'), false);
 await streamPage.locator('#dlg-link .dfoot [data-close]').click();
 await streamPage.getByRole('button', { name: 'New tunnel', exact: true }).click();
 await streamPage.locator('.proto-card').filter({ has: streamPage.locator('code', { hasText: /^quic-datagram$/ }) }).click();
 const quicCongestion = streamPage.getByLabel('QUIC congestion control', { exact: true });
 const quicObfuscation = streamPage.getByLabel('QUIC packet obfuscation', { exact: true });
 assert.equal(await streamTLS.isVisible(), false);
 assert.equal(await streamPage.getByLabel('Tunnel port (UDP)', { exact: true }).isVisible(), true);
 assert.equal(await quicCongestion.inputValue(), 'reno');
 await quicCongestion.selectOption('bbr');
 const fecMode = streamPage.getByLabel('Forward error correction', { exact: true });
 assert.equal(await fecMode.locator('option:checked').textContent(), 'Off');
 await fecMode.selectOption('adaptive');
 await quicObfuscation.focus();
 await streamPage.keyboard.press('Space');
 assert.equal(await quicObfuscation.isChecked(), true);
 assert.equal(await streamPage.locator('#dlg-new').evaluate(e => e.scrollWidth <= e.clientWidth), true);
 await streamPage.getByLabel('Kharej server IP', { exact: true }).fill('203.0.113.9');
 await streamPage.locator('#create-form [type=submit]').click();
 await streamPage.locator('#dlg-link').waitFor({ state: 'visible' });
 assert.equal(state.lastCreate.method, 'quic-datagram');
 assert.equal(state.lastCreate.reverse, true);
 assert.equal(Object.hasOwn(state.lastCreate, 'direct_l4'), false);
 assert.equal(state.lastCreate.stream_tls, true);
 assert.equal(state.lastCreate.quic_congestion, 'bbr');
 assert.equal(state.lastCreate.quic_obfuscate, true);
 assert.equal(state.lastCreate.fec_mode, 'adaptive');
 assert.equal(Object.hasOwn(state.lastCreate, 'stream_padding'), false);
 await streamPage.locator('#dlg-link .dfoot [data-close]').click();
 await streamPage.getByRole('button', { name: 'New tunnel', exact: true }).click();
 await streamPage.locator('.proto-card').filter({ has: streamPage.locator('code', { hasText: /^rev\+game-fec$/ }) }).click();
 assert.equal(await fecMode.isVisible(), false);
 await streamPage.locator('#dlg-new summary').click();
 assert.equal(await realClientIP.isVisible(), true);
 await streamPage.locator('#f-noiface').uncheck();
 assert.equal(await realClientIP.isVisible(), false);
 assert.equal(await fecMode.locator('option:checked').textContent(), 'Fixed (2+1)');
 await fecMode.selectOption('adaptive');
 assert.equal(await streamPage.getByLabel('MTU', { exact: true }).getAttribute('placeholder'), 'Auto (1411)');
 await streamPage.locator('[data-tmode="0"]').click();
 assert.equal(await streamPage.locator('#f-noiface').isVisible(), false);
 assert.equal(await streamPage.locator('#f-method option[value="faketcp"]').isDisabled(), true);
 assert.equal(await streamPage.locator('#f-method option[value="game-dtls"]').isDisabled(), true);
 await streamPage.getByLabel('Kharej server IP', { exact: true }).fill('203.0.113.9');
 await streamPage.locator('#create-form [type=submit]').click();
 await streamPage.locator('#dlg-link').waitFor({ state: 'visible' });
 assert.equal(state.lastCreate.method, 'game-fec');
 assert.equal(state.lastCreate.reverse, false);
 assert.equal(state.lastCreate.no_interface, false);
 assert.equal(state.lastCreate.fec_mode, 'adaptive');
 await streamPage.locator('#dlg-link .dfoot [data-close]').click();
 await streamPage.getByRole('button', { name: 'New tunnel', exact: true }).click();
 await streamPage.locator('#f-address-family').selectOption('6');
 await streamPage.locator('.proto-card').filter({ has: streamPage.locator('code', { hasText: /^atlas$/ }) }).click();
 assert.equal(await streamPage.locator('#f-l4port-l').textContent(), 'Tunnel port (TCP and UDP)');
 assert.equal(await streamTLS.isVisible(), false);
 assert.equal(await quicObfuscation.isVisible(), false);
 await streamPage.getByLabel('Kharej server IP', { exact: true }).fill('2001:db8::20');
 await streamPage.locator('#create-form [type=submit]').click();
 await streamPage.locator('#dlg-link').waitFor({ state: 'visible' });
 assert.equal(state.lastCreate.method, 'atlas');
 assert.equal(state.lastCreate.address_family, '6');
 assert.equal(state.lastCreate.reverse, true);
 assert.equal(state.lastCreate.stream_tls, true);
 assert.ok(['direct_l4', 'quic_congestion', 'quic_obfuscate', 'fec_mode', 'stream_padding'].every(key => !Object.hasOwn(state.lastCreate, key)));
 await streamPage.locator('#dlg-link .dfoot [data-close]').click();
 const atlasRuntime = streamPage.locator('.tun').filter({ has: streamPage.locator('.tun-protocol', { hasText: /^ATLAS$/ }) });
 assert.equal(await atlasRuntime.locator('.tun-protocol').textContent(), 'ATLAS');
 assert.ok(await atlasRuntime.evaluate(card => card.scrollWidth <= card.clientWidth));
 await streamPage.close();
 reset();
 const ui = watchPage(await browser.newPage({ viewport: { width: 1440, height: 900 } }));
 state.tunnels.push({ ...makeTunnel({ ports: ['80', '443', '8080', '9090=81'] }), state: 'awaiting peer', quota_gb: 25, quota: { active: true, quota_gb: 25 } });
 await login(ui);
 const sponsor = ui.locator('#panel-sponsor');
 await sponsor.locator('.sc-media.ready img').waitFor();
 async function checkSponsorLinks() {
  assert.equal(await sponsor.locator('.sc-cta').textContent(), sponsorLabel);
  for (const selector of ['.sc-link', '.sc-cta']) {
   const link = sponsor.locator(selector);
   assert.equal(await link.getAttribute('href'), sponsorLink);
   assert.equal(await link.getAttribute('target'), '_blank');
   assert.equal(await link.getAttribute('rel'), 'noopener noreferrer');
  }
 }
 await checkSponsorLinks();
 await sponsor.getByRole('button', { name: 'Switch sponsor preview' }).click();
 await sponsor.locator('.sc-media.ready video').waitFor();
 assert.ok(await sponsor.locator('video').evaluate(video => video.readyState >= 2 && video.videoWidth > 0));
 await checkSponsorLinks();
 await ui.setViewportSize({ width: 360, height: 800 });
 assert.equal(await ui.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
 await sponsor.getByRole('button', { name: 'Switch sponsor preview' }).click();
 await sponsor.locator('.sc-media.ready img').waitFor();
 await ui.setViewportSize({ width: 1440, height: 900 });
 assert.equal(await ui.locator('#overview-kpis').count(), 0);
 assert.doesNotMatch(await ui.locator('#view-overview').innerText(), /awaiting peer/i);
 assert.equal(await ui.locator('#tunnels article.tun').count(), 0, 'first login should leave hidden tunnel cards unmounted');
 const hiddenChanges = await ui.evaluateHandle(() => {
  let count = 0;
  const observer = new MutationObserver(records => { count += records.length; });
  for (const view of document.querySelectorAll('.view[hidden]')) {
   observer.observe(view, {attributes:true, childList:true, characterData:true, subtree:true});
  }
  return () => { observer.disconnect(); return count; };
 });
 const previousCurve = await ui.locator('#master-rx-line').getAttribute('d');
 state.tunnels[0].status.rx_bytes = 2 * 1024 * 1024;
 state.trafficFixture = { rx_history: series(10, 0).rx_history };
 await ui.waitForFunction(previous => document.getElementById('master-rx-line').getAttribute('d') !== previous, previousCurve, {timeout:12000});
 assert.equal(await hiddenChanges.evaluate(stop => stop()), 0, 'routine overview poll changed a hidden view');
 await hiddenChanges.dispose();
 await ui.locator('#nav-overview').focus();
 await ui.keyboard.press('ArrowRight');
 await ui.locator('#view-test').waitFor();
 await ui.keyboard.press('ArrowRight');
 await ui.locator('#tunnels .state').filter({ hasText: 'Awaiting peer' }).waitFor();
 assert.match(await ui.locator('#tunnels .tun-tot').first().textContent(), /↓ 2 MiB/, 'opening Tunnels must use the latest poll');
 await ui.locator('#nav-tunnels').focus();
 await ui.keyboard.press('Home');
 await ui.locator('#view-overview').waitFor();
 await ui.locator('#theme-btn').click();
 for (const mode of ['dark', 'light', 'auto']) {
  await ui.locator('[data-mode="' + mode + '"]').click();
  assert.equal(await ui.locator('html').getAttribute('data-theme'), mode);
 }
 for (const swatch of await ui.locator('#th-swatches button').all()) {
  await swatch.click();
  assert.equal(await swatch.getAttribute('aria-pressed'), 'true');
 }
 await ui.locator('#th-swatches [data-accent="mono"]').click();
 await ui.locator('[data-mode="dark"]').click();
 await ui.keyboard.press('Escape');
 await ui.locator('#dlg-theme').waitFor({ state: 'hidden' });
 assert.equal(await ui.locator('#theme-btn').evaluate(el => el === document.activeElement), true);
 await ui.screenshot({ path: 'test-results/overview-dark.png', fullPage: true });
 await ui.reload();
 await ui.locator('#nav-overview').waitFor();
 assert.equal(await ui.locator('html').getAttribute('data-theme'), 'dark');
 await ui.emulateMedia({ reducedMotion: 'reduce' });
 for (const width of [320, 360, 390, 560, 720, 768, 850, 960, 1024, 1280, 1440]) {
  await ui.setViewportSize({ width, height: 900 });
  for (const view of ['overview', 'test', 'tunnels', 'manage']) {
   await ui.locator('#nav-' + view).click();
   await ui.locator('#view-' + view).waitFor();
   assert.equal(await ui.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true, view + ' overflows ' + width);
  }
 }
 await ui.locator('#theme-btn').click();
 await ui.locator('[data-mode="light"]').click();
 await ui.keyboard.press('Escape');
 await ui.locator('#nav-overview').click();
 await ui.locator('#view-overview').waitFor();
 await ui.screenshot({ path: 'test-results/overview-light.png', fullPage: true });
 await ui.locator('#update-pill').click();
 await ui.locator('#u-run').click();
 await ui.locator('#c-ok').click();
 await ui.locator('#u-state').filter({ hasText: 'Version on disk: ' + fixtureNextVersion }).filter({ hasText: 'Failed service: fixture.service' }).waitFor();
 assert.equal(await ui.locator('#u-run').isEnabled(), true);
 await ui.keyboard.press('Escape');
 await ui.locator('#nav-manage').click();
 await ui.locator('[data-go="#/proxy"]').click();
 await ui.locator('#px-port').fill('10800');
 await ui.route('**/api/proxy', route => route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ error: 'Fixture service unavailable' }) }));
 await ui.locator('#proxy-form [type=submit]').click();
 await ui.locator('#proxy-error').filter({ hasText: 'Fixture service unavailable' }).waitFor();
 assert.equal(await ui.locator('#proxy-form [type=submit]').isEnabled(), true);
 await ui.unroute('**/api/proxy');
 await ui.keyboard.press('Escape');
 await ui.locator('#btn-manage-peer').click();
 await ui.locator('#peer-remote').fill('203.0.113.12');
 await ui.locator('#peer-form [type=submit]').click();
 await ui.locator('#dlg-peer').waitFor({ state: 'hidden' });
 assert.equal(state.tunnels[0].remote_ip, '203.0.113.12');
 await ui.locator('#btn-restart-all-2').click();
 await ui.locator('#c-ok').click();
 await ui.locator('#toast').filter({ hasText: 'All tunnels restarted' }).waitFor();
 const interval = ui.locator('[data-ar]').nth(1);
 await interval.click();
 await ui.waitForFunction(() => document.querySelectorAll('[data-ar]')[1].getAttribute('aria-pressed') === 'true');
 assert.equal(state.restartHours, Number(await interval.getAttribute('data-ar')));
 const downloaded = ui.waitForEvent('download');
 await ui.locator('#btn-backup').click();
 assert.equal(await (await downloaded).failure(), null);
 await ui.locator('#btn-bench').click();
 await ui.locator('#bench-status').filter({ hasText: 'No running tunnel to measure' }).waitFor();
 await ui.locator('#btn-optimize').click();
 await ui.locator('#toast').filter({ hasText: 'Kernel tuning applied' }).waitFor();
 await ui.locator('[data-go="#/telegram"]').click();
 await ui.locator('#tg-lang').selectOption('en');
 await ui.locator('#tg-token').fill('fixture-only-token');
 await ui.locator('#tg-chat').fill('1234');
 await ui.locator('#tg-form [type=submit]').click();
 await ui.locator('#toast').filter({ hasText: 'Telegram alerts saved' }).waitFor();
 await ui.locator('#tg-test').click();
 await ui.locator('#toast').filter({ hasText: 'Test message sent' }).waitFor();
 await ui.locator('#tg-remove').click();
 await ui.locator('#c-ok').click();
 await ui.locator('#toast').filter({ hasText: 'Telegram alerts removed' }).waitFor();
 assert.deepEqual(state.telegram, {});
 await ui.keyboard.press('Escape');
 await ui.locator('#nav-tunnels').click();
 const card = ui.locator('#tunnels .tun').first();
 const portsBtn = card.locator('.tun-kind button.q');
 assert.equal(await portsBtn.getAttribute('aria-controls'), 'dlg-ports');
 assert.match(await card.locator('.tun-hcap').textContent(), /↓/);
 assert.match(await card.locator('.tun-tot').textContent(), /↑/);
 await portsBtn.focus();
 await ui.keyboard.press('Enter');
 await ui.locator('#dlg-ports').waitFor();
 assert.equal(await ui.locator('#ports-list button').count(), 4);
 await ui.locator('#ports-search').fill('9090');
 assert.equal(await ui.locator('#ports-list button').count(), 1);
 await ui.locator('#ports-list button').click();
 await ui.locator('#ports-copy-all').click();
 await ui.keyboard.press('Escape');
 await card.locator('.tun-kind button.q:focus').waitFor();
 await card.locator('.tun-qm-trig').click();
 await ui.locator('#qa-gb').fill('0');
 await ui.locator('#qa-form [type=submit]').click();
 await ui.locator('#qa-error').waitFor();
 await ui.locator('[data-qadd="10"]').click();
 await ui.locator('#qa-form [type=submit]').click();
 await ui.locator('#dlg-quota-add').waitFor({ state: 'hidden' });
 assert.equal(state.tunnels[0].quota_gb, 35);
 await openCardMenuItem(card, 'Reset Usage');
 await ui.locator('#c-ok').click();
 await ui.locator('#toast').filter({ hasText: 'Reset usage' }).waitFor();
 await openCardMenuItem(card, 'Delete t1');
 await ui.keyboard.press('Escape');
 assert.equal(state.tunnels.length, 1);
 await openCardMenuItem(card, 'Delete t1');
 await ui.locator('#c-ok').click();
 await ui.locator('#tunnels .tun').waitFor({ state: 'hidden' });
 assert.equal(state.tunnels.length, 0);
 await ui.locator('#btn-logout').click();
 await ui.getByRole('button', {name:'Log in', exact:true}).waitFor();
 await ui.close();
 async function exerciseAutoRestartClockAndUpgrades() {
  reset();
  state.tunnels.push(makeTunnel({ name: 'alpha', method: 'atlas', family: 'Reverse-L4', reverse: true, role: 'iran', profile: 'hyper', lanes: 4, stream_tls: true, sni: 'cdn.example.com', ports: ['443', '8443', '2053', '2083'], quota_gb: 100, quota: { active: true, quota_gb: 100, used_bytes: 25e9, percent: 25, stopped: false } }));
  for (const locale of ['en-US', 'fa-IR']) {
   for (const width of [360, 1440]) {
    const context = await browser.newContext({ viewport: { width, height: 900 }, locale, colorScheme: width === 360 ? 'light' : 'dark' });
    const page = watchPage(await context.newPage());
    try {
     await page.goto(`http://panel.test:${port}${state.path}/`);
     await page.locator('#login-code').fill(fixtureCode);
     await page.locator('#login-form [type=submit]').click();
     await page.locator('#app:not([hidden]):not([aria-busy])').waitFor();
     await page.evaluate(mode => applyTheme(mode), width === 360 ? 'light' : 'dark');
     // 1. Check Total Traffic fluid wave triggers on fresh sample & settles to 0 active animations when idle
     await page.locator('#traffic-frame').scrollIntoViewIfNeeded();
     await page.evaluate(() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r))));
     state.trafficFixture = { rx_mbps: 142.5, tx_mbps: 38.2 };
     const waveCount = await page.evaluate(async () => {
      await refresh({ force: true });
      return document.getElementById('traffic-wave-band')?.getAnimations().length ?? 0;
     });
     assert.equal(waveCount, 1, `${locale} ${width}px fresh tick must trigger exactly 1 fluid wave sweep`);
     assert.ok(await page.locator('#overview-traffic').evaluate(el => el.scrollWidth <= el.clientWidth), `${locale} ${width}px overview-traffic overflow`);
     await page.waitForTimeout(950);
     const idleAnims = await page.evaluate(() => document.getElementById('traffic-wave-band')?.getAnimations().length ?? 0);
     assert.equal(idleAnims, 0, 'traffic wave must settle to 0 active animations when idle');
     state.trafficFixture = null;

     // 2. Check Tunnel Card 0px overflow & Line/Bars toggle persistence
     await page.locator('#nav-tunnels').click();
     const card = page.locator('#tunnels article.tun').first();
     await card.waitFor();
     assert.ok(await card.evaluate(el => el.scrollWidth <= el.clientWidth), `${locale} ${width}px tunnel card overflow`);
     assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth), `${locale} ${width}px page overflow on tunnels`);
     if (width === 1440) {
      const barsBtn = card.locator('.tun-vw button[data-view="bars"]');
      await barsBtn.click();
      assert.equal(await barsBtn.getAttribute('aria-pressed'), 'true');
      assert.equal(await barsBtn.evaluate(b => b.classList.contains('on')), true);
      assert.equal(await card.locator('.tun-mchart g').isHidden(), false);
      await page.evaluate(() => refresh({ force: true }));
      assert.equal(await barsBtn.getAttribute('aria-pressed'), 'true', 'Line/Bars choice must persist across refreshes');
     }

     // 3. Check Interactive Auto-Restart 24h Clock (3, 6, 9 o'clock — identical physical coords in EN LTR & FA RTL!)
     if (width === 1440) {
      state.restartHours = 0; state.restartHour = 0; state.restartMinute = 0;
      await page.locator('#nav-manage').click();
      const dial = page.locator('#ar-dial');
      await page.locator('#ar-status:not([aria-busy])').waitFor();
      await dial.scrollIntoViewIfNeeded();
      await dial.waitFor();
      for (const [fx, fy, wantTime, wantDeg] of [[0.34, 0, '06:00', 90], [0, 0.34, '12:00', 180], [-0.34, 0, '18:00', 270]]) {
       await dial.scrollIntoViewIfNeeded();
       const box = await dial.boundingBox();
       await page.mouse.click(box.x + box.width / 2 + box.width * fx, box.y + box.height / 2 + box.height * fy);
       await page.waitForFunction(expected => document.getElementById('ar-clock-time')?.getAttribute('data-time') === expected, wantTime, { timeout: 5000 });
       const gotDeg = Number(await page.locator('#ar-hand').getAttribute('data-angle'));
       assert.equal(gotDeg, wantDeg, `${locale} dial angle for ${wantTime}`);
      }
      assert.equal(state.restartHours, 24);
      assert.equal(state.restartHour, 18);
      assert.equal(state.restartMinute, 0);
      // Verify drag interaction updates immediately and persists on pointerup
      const box = await dial.boundingBox();
      const cx = box.x + box.width / 2, cy = box.y + box.height / 2, r = box.width * 0.34;
      await page.mouse.move(cx - r, cy);
      await page.mouse.down();
      await page.mouse.move(cx + r, cy, { steps: 6 });
      assert.equal(await page.locator('#ar-clock-time').getAttribute('data-time'), '06:00', `${locale} drag preview must update immediately`);
      const savedReq = page.waitForResponse(res => res.url().includes('/api/auto-refresh') && res.request().method() === 'POST');
      await page.mouse.up();
      await savedReq;
      await page.waitForFunction(() => document.getElementById('ar-hand')?.getAttribute('data-angle') === '90', undefined, { timeout: 5000 });
      assert.equal(state.restartHour, 6);
      await page.reload();
      await page.locator('#ar-status:not([aria-busy])').waitFor();
      assert.equal(await page.locator('#ar-clock-time').getAttribute('data-time'), '06:00', `${locale} clock time must persist after reload`);
      assert.equal(Number(await page.locator('#ar-hand').getAttribute('data-angle')), 90);
     }
    } finally { await context.close(); }
   }
  }
 }
 await exerciseAutoRestartClockAndUpgrades();
 async function exerciseRedesignAndSnow() {
  reset();
  const gib = 1024 ** 3;
  const fixtures = [
   { name: 'edge-ir1', role: 'iran', method: 'atlas', family: 'Reverse-L4', reverse: true, state: 'up', local_ip: '198.51.100.10', remote_ip: '203.0.113.21', port: 8443, profile: 'hyper', lanes: 4, stream_tls: true, sni: 'cdn.example.com', ports: ['443', '8443', '2053', '2083'], rx: 142.4, tx: 61.2, quota_gb: 200, quota: { active: true, quota_gb: 200, used_bytes: 58 * gib, percent: 29, stopped: false } },
   { name: 'edge-kh1', role: 'kharej', method: 'gre', family: 'L3-Direct', reverse: false, state: 'up', local_ip: '203.0.113.22', remote_ip: '198.51.100.10', port: 9001, profile: 'auto', ports: ['80', '443'], rx: 88.1, tx: 34.9 },
   { name: 'edge-down', role: 'iran', method: 'wss', family: 'Reverse-L4', reverse: true, state: 'failed', local_ip: '198.51.100.10', remote_ip: '203.0.113.45', port: 443, profile: 'turbo', stream_tls: true, ports: ['443', '8080', '9443'], rx: 12.6, tx: 5.4 },
   { name: 'edge-stop', role: 'iran', method: 'faketcp', family: 'Reverse-L4', reverse: true, state: 'inactive', local_ip: '198.51.100.10', remote_ip: '203.0.113.66', port: 7000, profile: 'eco', ports: ['7000'], rx: 4.2, tx: 1.9 },
  ];
  for (const { rx, tx, ...cfg } of fixtures) {
   const t = { ...makeTunnel(cfg), ...cfg };
   t.status = { service: cfg.state === 'inactive' ? 'inactive' : 'active', link_up: cfg.state === 'up', rx_bytes: Math.round(rx * gib), tx_bytes: Math.round(tx * gib), uptime_sec: cfg.state === 'up' ? 12345 : 0 };
   state.tunnels.push(t);
  }
  const base = `http://panel.test:${port}${state.path}`;
  for (const [locale, theme, width] of [
   ['en-US', 'dark', 1440],
   ['en-US', 'light', 1440],
   ['fa-IR', 'dark', 1440],
   ['fa-IR', 'light', 360],
   ['en-US', 'dark', 360],
  ]) {
   const context = await browser.newContext({ viewport: { width, height: 900 }, locale, colorScheme: theme, reducedMotion: 'no-preference' });
   const page = watchPage(await context.newPage());
   try {
    await page.addInitScript(({ tMode, l }) => {
     if (sessionStorage.getItem('__ct_init')) return;
     sessionStorage.setItem('__ct_init', '1');
     localStorage.setItem('ct-theme', tMode);
     localStorage.setItem('ct_lang', l);
     localStorage.removeItem('ct-snow');
    }, { tMode: theme, l: locale === 'fa-IR' ? 'fa' : 'en' });
    await page.goto(base + '/');
    await page.locator('#login-code').fill(fixtureCode);
    await page.locator('#login-form [type=submit]').click();
    await page.locator('#app:not([hidden]):not([aria-busy])').waitFor();
    await page.waitForTimeout(250);
    // Overview checks
    const tag = `${locale === 'fa-IR' ? 'fa' : 'en'}-${theme}-${width}`;
    assert.equal(await page.locator('#traffic-heading').textContent(), locale === 'fa-IR' ? 'ترافیک لحظه‌ای' : 'Traffic now');
    assert.equal(await page.locator('#ct-snow').getAttribute('data-snow-running'), 'true', `${tag} snow auto-active during Dec 15-Jan 7`);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true, `${tag} overview overflow`);
    const summaryText = await page.locator('#traffic-summary-bar').textContent();
    assert.match(summaryText, locale === 'fa-IR' ? /ارسال.*دریافت.*تونل/s : /sent.*received.*tunnels/s);
    await page.screenshot({ path: `test-results/redesign-overview-${tag}.png`, fullPage: true });
    // Tunnels 2-up layout checks
    await page.locator('#nav-tunnels').click();
    await page.locator('#tunnels article.tun').first().waitFor();
    await page.waitForTimeout(150);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true, `${tag} tunnels overflow`);
    if (width >= 1440) {
     const boxes = await page.locator('#tunnels article.tun').evaluateAll(els => els.map(e => {
      const r = e.getBoundingClientRect();
      return { x: r.x, y: r.y, w: r.width, h: r.height };
     }));
     assert.ok(Math.abs(boxes[0].y - boxes[1].y) <= 1, `${tag} first row cards share top y: ${JSON.stringify(boxes)}`);
     assert.ok(boxes[0].h >= 315, `${tag} card meets min-height 316px: ${JSON.stringify(boxes[0])}`);
     if (locale === 'fa-IR') assert.ok(boxes[0].x > boxes[1].x, `${tag} RTL puts first card on right`);
     else assert.ok(boxes[0].x < boxes[1].x, `${tag} LTR puts first card on left`);
     assert.ok(Math.abs(boxes[0].h - boxes[1].h) <= 1, `${tag} sibling cards match height: ${JSON.stringify(boxes)}`);
     await page.screenshot({ path: `test-results/redesign-tunnels-${tag}.png`, fullPage: true });
     const first = page.locator('#tunnels article.tun').first();
     // Toggle curve <-> bars and verify persistence across refresh
     const barsBtn = first.locator('.tun-vw button[data-view="bars"]');
     await barsBtn.click();
     assert.equal(await barsBtn.evaluate(b => b.classList.contains('on')), true);
     assert.equal(await first.locator('.tun-mchart g').isHidden(), false);
     // Verify overflow popover opens cleanly above .tun-foot without clipping and fits viewport bounds
     await first.locator('.tun-more-btn').click();
     await first.locator('.tun-more.on').waitFor({ state: 'visible' });
     const menuFits = await first.locator('.tun-more').evaluate(m => {
      const r = m.getBoundingClientRect();
      const cr = m.closest('.tun').getBoundingClientRect();
      return r.left >= 0 && r.right <= innerWidth && r.top >= 0 && r.bottom <= innerHeight && r.bottom <= cr.bottom;
     });
     assert.equal(menuFits, true, `${tag} .tun-more popover fits viewport and opens above footer`);
     await page.screenshot({ path: `test-results/redesign-tunnels-menu-${tag}.png`, fullPage: true });
     // Verify zero DOM node churn on live refresh tick while preserving open .tun-more & bars choice
     if (locale === 'en-US' && theme === 'dark') {
      const churn = await page.evaluate(async () => {
       const box = document.getElementById('tunnels');
       let nodes = 0;
       const obs = new MutationObserver(recs => {
        for (const r of recs) nodes += r.addedNodes.length + r.removedNodes.length;
       });
       obs.observe(box, { childList: true, subtree: true });
       await refresh({ force: true });
       obs.disconnect();
       return nodes;
      });
      assert.equal(churn, 0, 'routine refresh must cause 0 added/removed DOM nodes on tunnel cards');
      assert.equal(await first.locator('.tun-more.on').isVisible(), true, 'live refresh preserves open .tun-more');
      assert.equal(await barsBtn.evaluate(b => b.classList.contains('on')), true, 'live refresh preserves bars choice');
     }
     await page.keyboard.press('Escape');
     assert.equal(await first.locator('.tun-more.on').count(), 0);
     // Click outside closes open .tun-more
     await first.locator('.tun-more-btn').click();
     await first.locator('.tun-more.on').waitFor({ state: 'visible' });
     await page.locator('#t-count').click();
     assert.equal(await first.locator('.tun-more.on').count(), 0);
     await first.locator('.tun-vw button[data-view="curve"]').click();
    } else {
     const boxes = await page.locator('#tunnels article.tun').evaluateAll(els => els.map(e => ({ x: e.getBoundingClientRect().x, y: e.getBoundingClientRect().y })));
     assert.ok(boxes[1].y > boxes[0].y + 40, `${tag} mobile stacks cards in 1 column`);
     for (const mw of [320, 360, 390]) {
      await page.setViewportSize({ width: mw, height: 844 });
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true, `${tag} overflow at ${mw}px`);
     }
     await page.setViewportSize({ width, height: 900 });
     await page.screenshot({ path: `test-results/redesign-tunnels-${tag}.png`, fullPage: true });
    }
    // Snowfall engine performance & sprite checks (desktop + mobile)
    const snowInfo = await page.evaluate(() => {
     const c = document.getElementById('ct-snow');
     const src = typeof snowFrame === 'function' ? snowFrame.toString() : '';
     return {
      w: c.width, h: c.height, iw: innerWidth, ih: innerHeight,
      sprites: snowSprites.length, maxSprite: Math.max(...snowSprites.map(s => s.width)), light: snowSpritesLight, flakes: snowFlakes.length,
      hasDrawImage: /drawImage\(/.test(src),
      hasHeavyOps: /\b(arc|beginPath|fill|stroke|shadowBlur|createRadialGradient|save|restore)\b/.test(src),
     };
    });
    assert.equal(snowInfo.w, snowInfo.iw, `${tag} snow buffer locked to dpr=1 width`);
    assert.equal(snowInfo.h, snowInfo.ih, `${tag} snow buffer locked to dpr=1 height`);
    assert.equal(snowInfo.sprites, 4, `${tag} 4 pre-rendered offscreen snow sprites`);
    assert.ok(snowInfo.maxSprite <= 12, `${tag} fine snow sprites <= 12px`);
    assert.equal(snowInfo.light, theme === 'light', `${tag} snow sprites match theme`);
    assert.equal(snowInfo.flakes, width >= 900 ? 14 : 9, `${tag} sparse snow flake count`);
    assert.equal(snowInfo.hasDrawImage, true, `${tag} snowFrame renders via drawImage`);
    assert.equal(snowInfo.hasHeavyOps, false, `${tag} snowFrame has zero arc/beginPath/fill/stroke/shadowBlur/gradient/save/restore`);
    // Snowfall controls & pause verification (on first desktop context)
    if (locale === 'en-US' && theme === 'dark' && width === 1440) {
     await page.locator('#snow-btn').click();
     assert.equal(await page.locator('#ct-snow').getAttribute('data-snow-running'), 'false');
     assert.equal(await page.evaluate(() => localStorage.getItem('ct-snow')), 'off');
     await page.locator('#snow-btn').click();
     assert.equal(await page.locator('#ct-snow').getAttribute('data-snow-running'), 'true');
     assert.equal(await page.evaluate(() => localStorage.getItem('ct-snow')), 'on');
     await page.locator('#theme-btn').click();
     await page.locator('[data-snow-mode="off"]').click();
     assert.equal(await page.locator('#ct-snow').getAttribute('data-snow-running'), 'false');
     await page.locator('[data-snow-mode="auto"]').click();
     assert.equal(await page.locator('#ct-snow').getAttribute('data-snow-running'), 'true');
     await page.keyboard.press('Escape');
     await page.evaluate(() => {
      Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
      document.dispatchEvent(new Event('visibilitychange'));
     });
     assert.equal(await page.locator('#ct-snow').getAttribute('data-snow-running'), 'false', 'hidden tab pauses snowfall rAF');
     await page.evaluate(() => {
      Object.defineProperty(document, 'hidden', { configurable: true, get: () => false });
      document.dispatchEvent(new Event('visibilitychange'));
     });
     assert.equal(await page.locator('#ct-snow').getAttribute('data-snow-running'), 'true');
     await page.emulateMedia({ reducedMotion: 'reduce' });
     await page.waitForFunction(() => document.getElementById('ct-snow')?.getAttribute('data-snow-running') === 'false', undefined, { timeout: 3000 });
     assert.equal(await page.locator('#ct-snow').getAttribute('data-snow-running'), 'false', 'reduced motion pauses snowfall rAF');
     await page.emulateMedia({ reducedMotion: 'no-preference' });
     await page.waitForFunction(() => document.getElementById('ct-snow')?.getAttribute('data-snow-running') === 'true', undefined, { timeout: 3000 });
     // Query param override ?snow=0
     await page.goto(base + '/?snow=0');
     await page.locator('#app:not([hidden]):not([aria-busy])').waitFor();
     assert.equal(await page.locator('#ct-snow').getAttribute('data-snow-running'), 'false', '?snow=0 overrides auto');
     // Query param override ?snow=1 even when saved off
     await page.evaluate(() => localStorage.setItem('ct-snow', 'off'));
     await page.goto(base + '/?snow=1');
     await page.locator('#app:not([hidden]):not([aria-busy])').waitFor();
     assert.equal(await page.locator('#ct-snow').getAttribute('data-snow-running'), 'true', '?snow=1 overrides saved off');
    }
   } finally { await context.close(); }
  }
 }
 async function exerciseFleetUpdate() {
  reset();
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, locale: 'en-US' });
  const page = watchPage(await context.newPage());
  try {
   await login(page);
   await page.getByRole('tab', { name: 'Manage', exact: true }).click();
   await page.locator('#btn-fleet-update').click();
   await page.locator('#dlg-fleet-update[open]').waitFor({ state: 'visible' });
   assert.equal(await page.evaluate(() => location.hash), '#/fleet-update');
   await page.locator('#fu-peers-body tr[class="fu-row-self"]').waitFor({ state: 'visible' });

   // Verify peer eligibility, auto-selection, and strict XSS escaping
   const readyBox = page.locator('#fu-peers-body input[data-fu-peer="kh-ready"]');
   const blockedBox = page.locator('#fu-peers-body input[data-fu-peer="kh-blocked"]');
   const downBox = page.locator('#fu-peers-body input[data-fu-peer="kh-down"]');
   assert.equal(await readyBox.isChecked(), true);
   assert.equal(await readyBox.isDisabled(), false);
   assert.equal(await blockedBox.isChecked(), false);
   assert.equal(await blockedBox.isDisabled(), true);
   assert.equal(await downBox.isChecked(), false);
   assert.equal(await downBox.isDisabled(), true);
   assert.equal(await page.evaluate(() => window.__fuXss), undefined, 'peer reason must not execute HTML');
   assert.ok((await page.locator('#fu-peers-body').textContent()).includes('<img src=x onerror=window.__fuXss=1>'));

   // Verify kill-switch policy toggle calls POST /api/fleet-update/policy with CSRF
   await page.locator('#fu-policy-disabled').check();
   await page.waitForFunction(() => document.getElementById('fu-policy-disabled')?.disabled === false);
   await page.locator('#fu-policy-disabled').uncheck();
   await page.waitForFunction(() => document.getElementById('fu-policy-disabled')?.disabled === false);
   assert.deepEqual(state.fleet.policyCalls, [{ disabled: true }, { disabled: false }]);

   // Confirmation guard blocks starting without #fu-confirm checked
   assert.equal(await page.locator('#fu-confirm').isChecked(), false);
   await page.locator('#fu-start').click();
   assert.equal(await page.locator('#fu-error').isVisible(), true);
   assert.equal(state.fleet.startCalls.length, 0);

   // Verify 0px horizontal overflow at 320/360/390/1440 in EN (LTR) and FA (RTL)
   const overflow = {};
   for (const dir of ['ltr', 'rtl']) {
    await page.evaluate(d => {
     if (typeof applyLanguage === 'function') applyLanguage(d === 'rtl' ? 'fa' : 'en', false);
    }, dir);
    for (const vw of [320, 360, 390, 1440]) {
     await page.setViewportSize({ width: vw, height: 900 });
     const m = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
      delta: document.documentElement.scrollWidth - window.innerWidth,
     }));
     overflow[`${dir}-${vw}`] = m;
     assert.ok(m.scrollWidth <= m.innerWidth, `fleet modal overflow in ${dir} at ${vw}px: scrollWidth=${m.scrollWidth} innerWidth=${m.innerWidth}`);
    }
   }
   await page.evaluate(() => { if (typeof applyLanguage === 'function') applyLanguage('en', false); });
   await page.setViewportSize({ width: 1440, height: 900 });

   // GitHub mode start -> live polling -> 100% completion -> stops polling cleanly
   await page.locator('#fu-version').fill(fixtureNextVersion);
   await page.locator('#fu-confirm').check();
   await page.locator('#fu-start').click();
   await page.locator('#fu-peers-body progress.fu-bar[value="100"]').first().waitFor({ state: 'visible', timeout: 8000 });
   assert.equal(state.fleet.startCalls.length, 1);
   assert.equal(state.fleet.startCalls[0].kind, 'json');
   assert.equal(state.fleet.startCalls[0].csrf, 'fixture-csrf');
   assert.deepEqual(state.fleet.startCalls[0].body, {
    mode: 'github',
    version: fixtureNextVersion,
    delivery: 'relay',
    peers: ['kh-ready'],
    include_self: true,
    confirm: true
   });
   assert.equal(await page.locator('#fu-cancel').isHidden(), true);
   assert.equal(await page.locator('#fu-confirm').isChecked(), false);
   const callsAtDone = state.fleet.statusCalls;
   await page.waitForTimeout(1600);
   assert.equal(state.fleet.statusCalls, callsAtDone, 'fleet status polling must stop once job finishes');

   // Offline bundle upload sends multipart/form-data with X-CSRF-Token
   await page.locator('#fu-tab-upload').click();
   await page.locator('#fu-files').setInputFiles([{
    name: 'ctunnel-linux-amd64.tar.gz',
    mimeType: 'application/gzip',
    buffer: Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00])
   }]);
   assert.equal(await page.locator('#fu-files-list li').count(), 1);
   assert.ok((await page.locator('#fu-files-list').textContent()).includes('ctunnel-linux-amd64.tar.gz'));
   await page.locator('#fu-confirm').check();
   await page.locator('#fu-start').click();
   await page.waitForFunction(() => !document.getElementById('fu-files-list').children.length);
   assert.equal(state.fleet.startCalls.length, 2);
   const upCall = state.fleet.startCalls[1];
   assert.equal(upCall.kind, 'multipart');
   assert.ok(upCall.contentType.startsWith('multipart/form-data; boundary='));
   assert.equal(upCall.csrf, 'fixture-csrf');
   assert.ok(upCall.bodyText.includes('filename="ctunnel-linux-amd64.tar.gz"'));
   assert.ok(upCall.bodyText.includes('name="mode"'));
   assert.ok(upCall.bodyText.includes('upload'));
   assert.ok(upCall.bodyText.includes('["kh-ready"]'));
   assert.ok(upCall.bodyText.includes('name="confirm"'));

   // 409 Conflict shows error cleanly and resumes polling active job
   await page.locator('#fu-tab-github').click();
   state.fleet.conflictOnce = true;
   await page.locator('#fu-confirm').check();
   await page.locator('#fu-start').click();
   await page.locator('#fu-error:not([hidden])').waitFor({ state: 'visible' });
   await page.locator('#fu-cancel:not([hidden])').waitFor({ state: 'visible' });
   assert.equal(await page.locator('#fu-peers-body progress.fu-bar').first().getAttribute('value'), '55');
   await page.locator('#fu-cancel').click();
   await page.locator('#fu-cancel').waitFor({ state: 'hidden' });
   assert.equal(state.fleet.cancelCalls, 1);

   // Closing modal & reopening via command palette works cleanly
   await page.keyboard.press('Escape');
   await page.locator('#dlg-fleet-update[open]').waitFor({ state: 'hidden' });
   await page.locator('#cmd-open').click();
   await page.locator('#cmd-search').fill('Update All Servers');
   await page.locator('#cmd-results li').first().click();
   await page.locator('#dlg-fleet-update[open]').waitFor({ state: 'visible' });
   console.log('Fleet update overflow:', JSON.stringify(overflow));
  } finally { await context.close(); }
 }
 await exerciseRedesignAndSnow();
 await exerciseFleetUpdate();
 for (const locale of ['en-US', 'fa-IR']) {
  for (const viewport of [{width:1440,height:900}, {width:390,height:844}]) {
   await exerciseTunnelControls(locale, viewport);
  }
 }
 assert.deepEqual(errors, []);
 assert.deepEqual(consoleErrors, []);
 console.log('Expected fixture HTTP responses:', [...expectedHTTP].map(([response, count]) => `${response} (${count})`).join(', '));
 console.log('PASS: English and Persian desktop/mobile command palette, keyboard shortcuts, bilingual search, focus, theme toggling, filter and search combinations, combined traffic curves and missing samples, system clipboard for single and grouped port rules, IP and setup links');
 console.log('PASS: keyboard section navigation, waiting-peer state, 3 themes, 7 accents, persisted appearance, modal focus return, update restart failure, proxy HTTP failure, management controls and 4 sections at 11 widths (320–1440), no unexpected console or page errors');
 console.log('PASS: legacy Secure cookie recovery, login/overview race, update dialog, telemetry chart, health check, validation, Create, Edit, live log, stop/start, filters, failed-start retry, Iran listener, Kharej live job, direct deployment, restore, settings, hash routing, desktop/mobile overflow, built-in proxy scope and credentials, protected-stream options, listener return link, QUIC settings, adaptive FEC, and retired method filtering');
} finally { await browser.close({ reason: 'Panel browser suite cleanup' }); server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
