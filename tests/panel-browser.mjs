import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile, mkdir } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const preview = process.argv.includes('--preview');
const sourceHTML = await readFile(new URL('../pkg/webpanel/index.html', import.meta.url), 'utf8');
const html = preview ? sourceHTML
 .replace('<div class="workspace">', '<p class="hint" role="note">Local demo · Sample data</p><div class="workspace">')
 .replace('Enter the login code shown in the CLI under Web Panel.', 'Local demo · Sample data. Sign in with the code local-browser-fixture.')
 .replace('id="btn-check-update" class="btn" type="button">Check for update', 'id="btn-check-update" class="btn" type="button" disabled>Offline demo')
 : sourceHTML;
const hash = tag => "'sha256-" + createHash('sha256').update(html.split(`<${tag}>`)[1].split(`</${tag}>`)[0].replace(/\r\n?/g, '\n')).digest('base64') + "'";
const fixtureCode = 'local-browser-fixture';
const fixtureVersion = '2.2.0';
const versionSource = preview ? await readFile(new URL('../pkg/version/version.go', import.meta.url), 'utf8') : '';
const displayVersion = preview ? versionSource.match(/\bVersion\s*=\s*"([^"]+)"/)?.[1] || '' : fixtureVersion;
const fixtureNextVersion = 'v2.2.1';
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
const series = (rx, tx) => ({ rx_mbps: rx, tx_mbps: tx, rx_total: 1048576, tx_total: 524288, rx_history: Array.from({ length: 60 }, (_, i) => rx * (0.4 + 0.6 * i / 59)), tx_history: Array.from({ length: 60 }, (_, i) => tx * (0.4 + 0.6 * i / 59)) });
const telemetry = () => ({
 aggregate: series(12.5, 3.2),
 tunnels: Object.fromEntries(state.tunnels.map((t, i) => [t.name, series(2 + i, 1 + i)]))
});
const overview = () => ({ csrf_token: 'fixture-csrf', version: displayVersion, panel: config(), methods: [
 { Name: 'gre', Title: 'Kernel GRE', Family: 'L3-Direct', IPv6Underlay: false },
 { Name: 'dtls-1.3', Title: 'Encrypted UDP', Family: 'UDP-Crypt', IPv6Underlay: false },
 { Name: 'tcp', Title: 'TCP', Family: 'Reverse-L4', SupportsFRP: false },
 { Name: 'wss', Title: 'WSS', Family: 'Reverse-L4', SupportsFRP: false },
 { Name: 'quic-datagram', Title: 'QUIC DATAGRAM', Family: 'Reverse-L4', SupportsFRP: false },
 { Name: 'faketcp', Title: 'FakeTCP', Family: 'Stealth', SupportsFRP: false },
 { Name: 'game-fec', Title: 'Gaming FEC', Family: 'Gaming', Overhead: 65, SupportsFRP: false }
], system: { hostname: 'edge-01', os: 'Ubuntu 24.04 LTS', ipv4: '198.51.100.10', ipv6: '', uptime_sec: 281520, cores: 8, cpu_pct: 18, mem_total: 8589934592, mem_used: 2147483648, disk_total: 85899345920, disk_used: 12884901888, swap_total: 0, swap_used: 0, rx_rate: 7864320, tx_rate: 4194304, rx_total: 120259084288, tx_total: 75161927680, load: [0.4, 0.5, 0.3] }, tunnels: state.tunnels, telemetry: telemetry() });
const makeTunnel = payload => ({ ...payload, name: 't' + (state.tunnels.length + 1), method: payload.method || 'gre', role: payload.role || 'iran', remote_ip: payload.remote_ip || '203.0.113.8', tun_local4: '10.77.1.1', tun_remote4: '10.77.1.2', token: 'fixture-token', setup_link: 'ctunnel://fixture', ports: payload.ports || [], state: 'up', status: { rx_bytes: 1048576, tx_bytes: 524288 }, mikrotik: '' });
const directResult = { method: 'gre', family: 'L3-Direct', mode: 'DIRECT', sent: 10, received: 10, rtt_ms: 4, jitter_ms: 1.2, down_mbps: 200, up_mbps: 180 };
const reverseResult = { method: 'rev+dtls-1.3', family: 'UDP-Crypt', mode: 'REVERSE', sent: 10, received: 10, rtt_ms: 6, jitter_ms: 2, down_mbps: 120, up_mbps: 110 };
const incompleteResult = { ...directResult, method: 'fixture-partial', error: 'download throughput failed', download_status: 'failed', upload_status: 'ok', down_mbps: 0, up_mbps: 80 };
const echoResult = { ...directResult, method: 'fixture-echo', down_mbps: 0, up_mbps: 0 };
const resultRows = [directResult, reverseResult, incompleteResult, echoResult];
const sessionName = host => state.legacyCookie ? 'ct_session' : 'ct_session_v2_' + createHash('sha256').update('http|' + host.toLowerCase() + '|' + state.path).digest('hex').slice(0, 24);
const server = createServer(async (req, res) => {
 try {
  const prefix = state.path;
  const send = (status, data) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(data)); };
  if (req.method === 'GET' && req.url === prefix + '/') {
   res.writeHead(200, { 'Content-Type': 'text/html', 'Content-Security-Policy': `default-src 'none'; script-src ${hash('script')}; style-src ${hash('style')}; connect-src 'self'; img-src 'self' data:; media-src 'self'; base-uri 'none'` }); res.end(html); return;
  }
  if (!req.url.startsWith(prefix + '/api/')) { send(404, {}); return; }
  let raw = ''; for await (const b of req) raw += b;
  const body = raw ? JSON.parse(raw) : {};
  const route = req.url.slice(prefix.length);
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
  if (route === '/api/overview') { send(200, overview()); return; }
  const requestURL = new URL(route, 'http://fixture.invalid');
  if (['/api/sponsor', '/api/sponsor/image'].includes(requestURL.pathname)) { serveSponsor(req, res, requestURL, send); return; }
  if (route === '/api/hostips') { send(200, {}); return; }
  if (route === '/api/auto-refresh') {
   if (req.method === 'POST') state.restartHours = body.hours;
   send(200, { hours: state.restartHours || 0, now: new Date().toISOString(), next: new Date(Date.now() + 3600000).toISOString() }); return;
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
    : { started: true, from: fixtureVersion }); return;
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
   send(200, { current: fixtureVersion, latest: fixtureNextVersion, update_available: true, url: 'https://github.com/CIAUB/C-Tunnel/releases/tag/' + fixtureNextVersion, checked_at: new Date().toISOString() }); return;
  }
  if (route === '/api/tunnels') {
   state.createCalls++; state.lastCreate = body;
   const tunnel = makeTunnel(body); state.tunnels.push(tunnel);
   if (body.stream_tls && state.awaitPeer) {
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
  if (route === '/api/tunnels/t1' && req.method === 'DELETE') {
   state.tunnels = state.tunnels.filter(t => t.name !== 't1'); send(200, { ok: true }); return;
  }
  if (route === '/api/tunnels/t1/peer') {
   state.tunnels[0].remote_ip = body.remote_ip; send(200, { ok: true, remote_ip: body.remote_ip }); return;
  }
  if (route === '/api/tunnels/t1/quota/add' || route === '/api/tunnels/t1/quota/reset') {
   const t = state.tunnels[0];
   if (body.extra_gb) t.quota_gb = t.quota.quota_gb += body.extra_gb;
   else t.quota.used_bytes = 0;
   send(200, { ok: true }); return;
  }
  if (route === '/api/tunnels/t1' && req.method === 'PUT') {
   state.updateCalls++; state.lastUpdate = body;
   const tunnel = state.tunnels[0]; Object.assign(tunnel, body, { name: 't1' });
   send(200, { ...tunnel, ok: true }); return;
  }
  if (route === '/api/tunnels/t1/restart') { state.restartCalls++; send(200, { ok: true }); return; }
  if (route === '/api/tunnels/t1/stop' && req.method === 'POST') { state.stopCalls++; state.tunnels[0].state = 'inactive'; send(200, { ok: true }); return; }
  if (route === '/api/tunnels/t1/start' && req.method === 'POST') { state.startCalls++; state.tunnels[0].state = 'up'; send(200, { ok: true }); return; }
  if (route.startsWith('/api/tunnels/t1/logs?lines=') && req.method === 'GET') {
   send(200, { name: 't1', unit: 'ctunnel@t1.service', since: 'Sun 2026-11-01 20:00:00 UTC', lines: ['2026-11-01T20:00:01+0000 edge ctunnel[1]: tunnel t1 up', '2026-11-01T20:00:02+0000 edge ctunnel-engine[2]: error: write device: input/output error'] }); return;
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
   send(200, { active: true, link: 'ctunnel-test://fixture-link', host: '127.0.0.1', udp_port: 7712, tcp_port: 7711, raw_open: [4, 41, 47, 50, 97, 115], expires_at: new Date(Date.now() + 900000).toISOString(), rows: [] }); return;
  }
  if (route === '/api/linktest/server' && req.method === 'GET') {
   send(200, state.listener ? { active: true, link: 'ctunnel-test://fixture-link', host: '127.0.0.1', udp_port: 7712, tcp_port: 7711, raw_open: [4, 41, 47, 50, 97, 115], expires_at: new Date(Date.now() + 900000).toISOString(), rows: resultRows, report_text: 'FIXTURE VERDICT\\nDIRECT gre 200 Mbps' } : { active: false }); return;
  }
  if (route === '/api/linktest/server/stop' && req.method === 'POST') { state.listener = false; send(200, { ok: true }); return; }
  if (route === '/api/linktest/jobs' && req.method === 'POST') { state.jobStarted = true; send(202, { test_id: 'fixture-job', status: 'running' }); return; }
  if (['/api/linktest/jobs/fixture-job', '/api/linktest/jobs/fixture-job/stream'].includes(route) && req.method === 'GET') {
   const result = {
    test_id: 'fixture-job', status: 'done', rows: resultRows, text: 'DIRECT gre 200 Mbps\\nREVERSE rev+dtls-1.3 120 Mbps',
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
   const tunnel = makeTunnel({ method: body.test_id === 'fixture-reverse' ? 'dtls-1.3' : 'gre', reverse: body.test_id === 'fixture-reverse' }); state.tunnels.push(tunnel); send(200, { ...tunnel, ok: true }); return;
  }
  if (route === '/api/settings' && req.method === 'GET') { send(200, config()); return; }
  if (route === '/api/settings') {
   assert.equal(body.tls_mode, 'http'); state.path = body.base_path;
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
 state.tunnels.push(makeTunnel({ role: 'iran', method: 'gre' }));
 state.tunnels.push({ ...makeTunnel({ role: 'kharej', method: 'tcp' }), state: 'awaiting peer' });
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
const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROMIUM_PATH || undefined, args: ['--host-resolver-rules=MAP panel.test 127.0.0.1', '--no-proxy-server'] });
async function login(page, race = false) {
 await page.goto(`http://panel.test:${port}${state.path}/`);
 await page.getByLabel('Login code', { exact: true }).fill(fixtureCode);
 if (race) {
  const held = new Promise(resolve => { state.onOverviewHeld = resolve; });
  state.holdOverview = true;
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
  await Promise.race([held, new Promise((_, reject) => setTimeout(() => reject(new Error('overview was not held')), 5000))]);
 }
 await page.getByRole('button', { name: 'Log in', exact: true }).click();
 await page.getByRole('tab', { name: 'Tunnels', exact: true }).waitFor();
}
const errors = [];
const consoleErrors = [];
const expectedHTTP = new Map();
function watchPage(page) {
 page.on('pageerror', error => errors.push(error.message));
 page.on('response', response => {
  if (response.status() < 400) return;
  const path = new URL(response.url()).pathname.replace(state.path, '');
  const expectedAuth = response.status() === 401 && ['/api/login', '/api/overview', '/api/hostips', '/api/sponsor'].includes(path);
  const injected = response.status() === 503 && path === '/api/proxy';
  if (expectedAuth || injected) expectedHTTP.set(response.url(), response.status());
  else errors.push(response.status() + ' ' + path);
 });
 page.on('console', message => {
  if (message.type() !== 'error') return;
  if (message.text().startsWith('Failed to load resource:') && expectedHTTP.has(message.location().url)) return;
  consoleErrors.push(message.text() + ' ' + message.location().url);
 });
 return page;
}
try {
 const page = watchPage(await browser.newPage({ viewport: { width: 1440, height: 1000 } }));
 // Reproduce the legacy Secure-cookie collision on a non-loopback hostname.
 await page.context().addCookies([{ name: 'ct_session', value: 'old-secure-session', domain: 'panel.test', path: '/', secure: true, httpOnly: true, sameSite: 'Strict' }]);
 state.legacyCookie = true;
 await page.goto(`http://panel.test:${port}${state.path}/`);
 await page.getByLabel('Login code', { exact: true }).fill(fixtureCode);
 await page.getByRole('button', { name: 'Log in', exact: true }).click();
 await page.locator('#toast').filter({ hasText: 'Session expired' }).waitFor({ state: 'visible' });
 assert.equal(await page.getByRole('button', { name: 'New tunnel', exact: true }).isVisible(), false);
 state.legacyCookie = false;
 // Login must succeed with that cookie still present and a stale overview in flight.
 await login(page, true);
 await page.locator('#update-pill').waitFor({ state: 'visible' });
 assert.ok((await page.locator('#update-pill').textContent()).includes(fixtureNextVersion));
 await page.locator('#update-pill').click();
 await page.locator('#dlg-update').waitFor({ state: 'visible' });
 assert.equal(await page.locator('#u-current').textContent(), fixtureVersion);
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
 await page.getByLabel('MTU', { exact: true }).fill('1400');
 await page.locator('#create-form [type=submit]').click();
 await page.locator('#dlg-link').waitFor({ state: 'visible' });
 assert.equal(state.createCalls, 1); assert.equal(state.lastCreate.mtu, 1400); assert.equal(state.lastCreate.remote_ip, '203.0.113.8');
 await page.locator('#dlg-link .dfoot [data-close]').click();
 await page.getByRole('button', { name: 'Edit', exact: true }).click();
 assert.equal(await page.evaluate(() => location.hash), '#/t/t1/edit');
 await page.getByLabel('MTU', { exact: true }).fill('1300');
 await page.locator('#create-form [type=submit]').click();
 await page.locator('#dlg-link').waitFor({ state: 'visible' });
 assert.equal(state.updateCalls, 1); assert.equal(state.lastUpdate.mtu, 1300);
 await page.locator('#dlg-link .dfoot [data-close]').click();
 // Live log: routed per tunnel, lines coloured by level, filterable.
 await page.getByRole('button', { name: 'Logs', exact: true }).click();
 await page.locator('#log-list li.err').waitFor();
 assert.equal(await page.evaluate(() => location.hash), '#/t/t1/logs');
 await page.locator('#log-filter').fill('tunnel t1 up');
 assert.equal(await page.locator('#log-list li').count(), 1);
 await page.locator('#dlg-logs .dfoot [data-close]').click();
 await page.waitForFunction(() => location.hash === '#/tunnels');
 // Stop asks first, then the card shows Stopped and offers Start.
 await page.getByRole('button', { name: 'Stop', exact: true }).click();
 await page.locator('#c-ok').click();
 await page.locator('#tunnels .tun .state').filter({ hasText: 'Stopped' }).waitFor();
 assert.equal(state.stopCalls, 1);
 await page.getByRole('button', { name: 'Start', exact: true }).click();
 await page.locator('#tunnels .tun .state').filter({ hasText: 'Connected' }).waitFor();
 assert.equal(state.startCalls, 1);
 await page.locator('[data-filter="up"]').click();
 assert.equal(await page.locator('#tunnels .tun').count(), 1);
 await page.locator('[data-filter="reverse"]').click();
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
 await page.locator('#t-link').fill('ctunnel-test://fixture');
 await page.getByRole('button', { name: 'Run connection test', exact: true }).click();
 await page.getByRole('button', { name: /^Deploy Best Direct \(/ }).waitFor();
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
 const streamEdge = streamPage.getByLabel('WSS reverse proxy (optional)', { exact: true });
 const streamPadding = streamPage.getByLabel('Encrypted padding (0–256 bytes)', { exact: true });
 const streamJitter = streamPage.getByLabel('Optional handshake jitter (0–25 ms)', { exact: true });
 assert.equal(await streamTLS.isVisible(), true); // Reverse GRE uses a TCP carrier.
 assert.equal(await streamTLS.isChecked(), false);
 await streamPage.locator('[data-tmode="0"]').click();
 assert.equal(await streamTLS.isVisible(), false); // Direct GRE with AUTO is raw.
 await streamPage.locator('[data-prof="turbo"]').click();
 assert.equal(await streamTLS.isVisible(), true);
 await streamPage.locator('.proto-card').filter({ has: streamPage.locator('code', { hasText: /^direct\+wss$/ }) }).click();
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
 await streamPage.getByLabel('Kharej server IP', { exact: true }).fill('203.0.113.8');
 await streamPage.locator('#create-form [type=submit]').click();
 await streamPage.getByRole('heading', { name: 'Waiting for listener setup link' }).waitFor();
 assert.match(await streamPage.locator('#d-link-help').textContent(), /back here to verify its fingerprint/);
 assert.match(await streamPage.locator('#toast').textContent(), /Tunnel saved. Waiting/);
 assert.equal(state.lastCreate.stream_tls, true);
 assert.equal(state.lastCreate.stream_edge, 'edge.example.com:443');
 assert.equal(state.lastCreate.stream_padding, 256);
 assert.equal(state.lastCreate.stream_jitter_ms, 25);
 assert.equal(Object.hasOwn(state.lastCreate, 'stream_pin'), false);
 await streamPage.locator('#dlg-link .dfoot [data-close]').click();
 await streamPage.locator('#tunnels .tun .state').filter({ hasText: 'Waiting for listener link' }).waitFor();
 assert.equal(await streamPage.getByRole('button', { name: 'Restart', exact: true }).isVisible(), false);
 assert.equal(await streamPage.locator('#tunnels .tun').evaluate(e => e.scrollWidth <= e.clientWidth), true);
 await streamPage.getByRole('button', { name: 'Add from link', exact: true }).click();
 await streamPage.getByLabel('Setup link', { exact: true }).fill('ctunnel://listener-return');
 await streamPage.locator('#import-form [type=submit]').click();
 await streamPage.getByRole('heading', { name: 'Setup link for t1' }).waitFor();
 await streamPage.locator('#dlg-link .dfoot [data-close]').click();
 await streamPage.locator('#tunnels .tun .state').filter({ hasText: 'Connected' }).waitFor();
 await streamPage.getByRole('button', { name: 'Edit', exact: true }).click();
 await streamPage.locator('#dlg-new').waitFor({ state: 'visible' });
 assert.equal(await streamTLS.isChecked(), true);
 assert.equal(await streamEdge.inputValue(), 'edge.example.com:443');
 await streamPage.locator('.proto-card').filter({ has: streamPage.locator('code', { hasText: /^direct\+tcp$/ }) }).click();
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
 await streamPage.getByRole('button', { name: 'Edit', exact: true }).click();
 await streamTLS.uncheck();
 assert.equal(await chunkVariation.isVisible(), false);
 await streamPage.locator('#create-form [type=submit]').click();
 await streamPage.getByRole('heading', { name: 'Setup link for t1' }).waitFor();
 assert.equal(state.lastUpdate.stream_tls, false);
 assert.equal(Object.hasOwn(state.lastUpdate, 'stream_padding'), false);
 assert.equal(Object.hasOwn(state.lastUpdate, 'stream_jitter_ms'), false);
 await streamPage.locator('#dlg-link .dfoot [data-close]').click();
 await streamPage.getByRole('button', { name: 'New tunnel', exact: true }).click();
 await streamPage.locator('[data-tmode="0"]').click();
 await streamPage.locator('.proto-card').filter({ has: streamPage.locator('code', { hasText: /^direct\+quic-datagram$/ }) }).click();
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
 assert.equal(state.lastCreate.stream_tls, true);
 assert.equal(state.lastCreate.quic_congestion, 'bbr');
 assert.equal(state.lastCreate.quic_obfuscate, true);
 assert.equal(state.lastCreate.fec_mode, 'adaptive');
 assert.equal(Object.hasOwn(state.lastCreate, 'stream_padding'), false);
 await streamPage.locator('#dlg-link .dfoot [data-close]').click();
 await streamPage.getByRole('button', { name: 'New tunnel', exact: true }).click();
 await streamPage.locator('[data-tmode="0"]').click();
 await streamPage.locator('.proto-card').filter({ has: streamPage.locator('code', { hasText: /^game-fec$/ }) }).click();
 assert.equal(await fecMode.isVisible(), false);
 await streamPage.locator('#dlg-new summary').click();
 await streamPage.locator('#f-noiface').uncheck();
 assert.equal(await fecMode.locator('option:checked').textContent(), 'Fixed (2+1)');
 await fecMode.selectOption('adaptive');
 assert.equal(await streamPage.getByLabel('MTU', { exact: true }).getAttribute('placeholder'), 'Auto (1411)');
 await streamPage.locator('.proto-card').filter({ has: streamPage.locator('code', { hasText: /^faketcp$/ }) }).click();
 assert.equal(await fecMode.isVisible(), false);
 const fakeHandshake = streamPage.getByLabel('FakeTCP handshake', { exact: true });
 const rstGuard = streamPage.getByLabel('FakeTCP RST guard', { exact: true });
 assert.equal(await fakeHandshake.isChecked(), false);
 assert.equal(await rstGuard.isChecked(), true);
 await fakeHandshake.check();
 await rstGuard.uncheck();
 await streamPage.getByLabel('Kharej server IP', { exact: true }).fill('203.0.113.9');
 await streamPage.locator('#create-form [type=submit]').click();
 await streamPage.locator('#dlg-link').waitFor({ state: 'visible' });
 assert.equal(state.lastCreate.faketcp_handshake, true);
 assert.equal(state.lastCreate.faketcp_rst_guard, false);
 assert.equal(Object.hasOwn(state.lastCreate, 'fec_mode'), false);
 await streamPage.close();
 reset();
 const ui = watchPage(await browser.newPage({ viewport: { width: 1440, height: 900 } }));
 state.tunnels.push({ ...makeTunnel({ ports: ['80', '443', '8080', '9090=81'] }), state: 'awaiting peer', quota_gb: 25, quota: { active: true, quota_gb: 25 } });
 await login(ui);
 const sponsor = ui.locator('#ov-sponsor');
 await sponsor.locator('.sc-media.ready img').waitFor();
 assert.equal(await sponsor.locator('.sc-cta').getAttribute('href'), sponsorLink);
 await sponsor.getByRole('button', { name: 'Switch sponsor preview' }).click();
 await sponsor.locator('.sc-media.ready video').waitFor();
 assert.ok(await sponsor.locator('video').evaluate(video => video.readyState >= 2 && video.videoWidth > 0));
 await ui.setViewportSize({ width: 360, height: 800 });
 assert.equal(await ui.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
 await sponsor.getByRole('button', { name: 'Switch sponsor preview' }).click();
 await sponsor.locator('.sc-media.ready img').waitFor();
 await ui.setViewportSize({ width: 1440, height: 900 });
 await ui.locator('#ov-alerts').filter({ hasText: '1 tunnel awaiting peer' }).waitFor();
 await ui.locator('#nav-overview').focus();
 await ui.keyboard.press('ArrowRight');
 await ui.locator('#view-test').waitFor();
 await ui.keyboard.press('ArrowRight');
 await ui.locator('#tunnels .state').filter({ hasText: 'Awaiting peer' }).waitFor();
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
 await ui.locator('#u-state').filter({ hasText: /Version on disk: v2.2.1.*Failed service: fixture.service/ }).waitFor();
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
 await ui.locator('.port-more').click();
 await ui.locator('#ports-search').fill('9090');
 assert.equal(await ui.locator('#ports-list button').count(), 1);
 await ui.locator('#ports-list button').click();
 await ui.locator('#ports-copy-all').click();
 await ui.keyboard.press('Escape');
 await ui.getByRole('button', { name: '+ Add Quota' }).click();
 await ui.locator('#qa-gb').fill('0');
 await ui.locator('#qa-form [type=submit]').click();
 await ui.locator('#qa-error').waitFor();
 await ui.locator('[data-qadd="10"]').click();
 await ui.locator('#qa-form [type=submit]').click();
 await ui.locator('#dlg-quota-add').waitFor({ state: 'hidden' });
 assert.equal(state.tunnels[0].quota_gb, 35);
 await ui.getByRole('button', { name: 'Reset Usage' }).click();
 await ui.locator('#c-ok').click();
 await ui.locator('#toast').filter({ hasText: 'Reset usage' }).waitFor();
 await ui.getByRole('button', { name: 'Delete t1', exact: true }).click();
 await ui.keyboard.press('Escape');
 assert.equal(state.tunnels.length, 1);
 await ui.getByRole('button', { name: 'Delete t1', exact: true }).click();
 await ui.locator('#c-ok').click();
 await ui.locator('#tunnels .tun').waitFor({ state: 'hidden' });
 assert.equal(state.tunnels.length, 0);
 await ui.locator('#btn-logout').click();
 await ui.getByRole('button', {name:'Log in', exact:true}).waitFor();
 await ui.close();
 assert.deepEqual(errors, []);
 assert.deepEqual(consoleErrors, []);
 console.log('PASS: keyboard section navigation, waiting-peer state, 3 themes, 7 accents, persisted appearance, modal focus return, update restart failure, proxy HTTP failure, management controls and 4 sections at 11 widths (320–1440), no unexpected console or page errors');
 console.log('PASS: legacy Secure cookie recovery, login/overview race, update dialog, telemetry chart, health check, validation, Create, Edit, live log, stop/start, filters, failed-start retry, Iran listener, Kharej live job, direct deployment, restore, settings, hash routing, desktop/mobile overflow, built-in proxy scope and credentials, protected-stream options, listener return link, QUIC settings, adaptive FEC, FakeTCP settings');
} finally { await browser.close(); server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
