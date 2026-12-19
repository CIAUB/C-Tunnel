// Driven by TestBrowserPanelAPI against the Go handler and a temporary store.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_PATH || 'playwright');
const { base, code, version } = JSON.parse(readFileSync(0, 'utf8'));
const browser = await chromium.launch({
  headless: true,
  executablePath: process.env.CHROMIUM_PATH || undefined,
});

try {
  const context = await browser.newContext();
  context.setDefaultTimeout(12000);
  const page = await context.newPage();
  // Check the production HTML after version substitution, minification and CSP.
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
  const login = await page.goto(base + '/');
  assert.equal(login.status(), 200);
  await page.getByRole('button', { name: 'Log in', exact: true }).waitFor();
  const label = (await page.locator('#login-version').textContent()).trim();
  assert.equal(label, 'v' + version.replace(/^v/, ''));
  assert.match(await page.locator('#login-connection').textContent(), /local.*loopback/i);
  assert.deepEqual(errors, []);
  // Continue on the API's origin without starting dashboard polling.
  const session = await page.goto(base + '/api/session');
  assert.equal(session.status(), 200);
  assert.equal((await session.json()).authenticated, false);

  async function request(route, status, { body, csrf } = {}) {
    const result = await page.evaluate(async ({ url, body, csrf }) => {
      const response = await fetch(url, {
        method: body === undefined ? 'GET' : 'POST',
        headers: {
          ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
          ...(csrf ? { 'X-CSRF-Token': csrf } : {}),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      return { status: response.status, json: await response.json() };
    }, { url: base + '/api/' + route, body, csrf });
    assert.equal(result.status, status, `${route}: ${JSON.stringify(result.json)}`);
    return result.json;
  }

  await request('overview', 401);
  assert.equal((await request('login', 200, { body: { code } })).ok, true);
  assert.equal((await request('session', 200)).authenticated, true);
  assert.ok((await context.cookies(base + '/')).some(c => c.httpOnly && c.sameSite === 'Strict'));

  const overview = await request('overview', 200);
  assert.equal(overview.version, version);
  assert.equal(overview.methods.filter(m => !m.Legacy).length, 21);
  const direct = ['eoip','game-dup','game-fec','game-udp','gre','ipip','stealth-tcp','stealth-ws','vxlan','wireguard','xgre'];
  const reverse = ['atlas','game-dup','game-fec','game-udp','gre','helios','ipip','quic-datagram','stealth-tcp','stealth-ws','tcp','tcpmux','udp','ws','wsmux','wss','wssmux','xgre'];
  const atlas = overview.methods.find(m => m.Name === 'atlas');
  assert.equal(atlas.ID, 53);
  assert.equal(atlas.PinnedTLSRequired, true);
  assert.equal(atlas.StandaloneTestAvailable, true);
  assert.equal(overview.methods.find(m => m.Name === 'quic-datagram').StandaloneTestAvailable, true);
  assert.equal(overview.methods.filter(m => m.StandaloneTestAvailable).length, 21);
  for (const width of [360, 768, 1440]) {
    const ui = await context.newPage();
    await ui.setViewportSize({ width, height: 900 });
    const faults = [];
    ui.on('pageerror', e => faults.push(e.message));
    ui.on('console', m => { if (m.type() === 'error') faults.push(m.text()); });
    ui.on('response', r => { if (r.status() >= 400) faults.push(r.status() + ' ' + r.url()); });
    await ui.goto(base + '/');
    await ui.getByRole('tab', { name: 'Tunnels', exact: true }).click();
    await ui.getByRole('button', { name: 'New tunnel', exact: true }).click();
    const available = id => ui.locator(id + ' option:enabled').evaluateAll(options =>
      options.map(o => o.value).filter(Boolean).sort());
    for (const family of ['4', '6']) {
      await ui.locator('#f-address-family').selectOption(family);
      for (const [mode, methods] of [['1', reverse], ['0', direct]]) {
        await ui.locator('[data-tmode="' + mode + '"]').click();
        assert.deepEqual(await available('#f-method'), methods);
        assert.equal(await ui.locator('.proto-card').count(), methods.length);
        const atlasCard = ui.locator('.proto-card').filter({ has: ui.locator('code', { hasText: /^atlas$/ }) });
        if (mode === '1') {
          for (const name of ['ws','wsmux','wss','wssmux']) {
            const card = ui.locator('.proto-card').filter({ has: ui.locator('code', { hasText: new RegExp('^'+name+'$') }) });
            await card.click();
            assert.equal(await ui.locator('#f-method').inputValue(), name);
            assert.equal(await ui.locator('#f-sni').isVisible(), true);
            assert.equal(await ui.locator('#f-l4port').isVisible(), true);
          }
          await ui.locator('#proto-tabs .original').click();
          assert.deepEqual(await ui.locator('.proto-card code').allTextContents(), ['atlas','helios']);
          const groups = ui.locator('#proto-subgroups button');
          assert.deepEqual(await groups.allTextContents(), ['Core Engines', 'Gaming']);
          await groups.last().click();
          const games = await ui.locator('.proto-card code').allTextContents();
          assert.deepEqual(games.map(code => code.replace(/^rev\+/, '')).sort(), ['game-dup', 'game-fec', 'game-udp']);
          await groups.first().click();
          await ui.locator('.proto-card').filter({ hasText: 'helios' }).click();
          assert.equal(await ui.locator('#f-method').inputValue(), 'helios');
          assert.equal(await ui.locator('#f-stream-tls').isVisible(), false);
          await atlasCard.click();
          await ui.locator('#proto-tabs .proto-tab').first().click();
          assert.equal(await ui.locator('#f-method').inputValue(), 'atlas');
          assert.equal(await ui.locator('#f-l4port-l').textContent(), 'Tunnel port (TCP and UDP)');
          assert.equal(await ui.locator('#quic-wrap').isVisible(), false);
          assert.equal(await ui.locator('#f-stream-tls').isVisible(), false);
          assert.equal(await ui.locator('#f-fec-mode').isVisible(), false);
          assert.equal(await ui.locator('#f-real-ip').isEnabled(), true);
        } else {
          assert.equal(await atlasCard.count(), 0);
          assert.equal(await ui.locator('#f-backup option[value="atlas"]').isDisabled(), true);
        }
        await ui.locator('.proto-card').filter({ has: ui.locator('code', { hasText: /game-fec$/ }) }).click();
        assert.equal(await ui.locator('#noiface-wrap').evaluate(e => e.hidden), mode === '0');
        if (mode === '0') assert.ok((await available('#f-backup')).every(m => direct.includes(m)));
        assert.ok(await ui.locator('#dlg-new').evaluate(e => e.scrollWidth <= e.clientWidth));
      }
    }
    await ui.keyboard.press('Escape');
    await ui.locator('#nav-test').click();
    await ui.locator('#t-mode-kharej').click();
    assert.deepEqual(await ui.locator('[data-scope] b').allTextContents(), ['All Methods', 'Select Methods']);
    await ui.locator('[data-scope="custom"]').click();
    assert.equal(await ui.locator('#t-picker-grid input').count(), 21);
    await ui.locator('[data-pick-fam="none"]').click();
    for (const name of ['ws','wsmux','wss','wssmux','atlas','helios','quic-datagram']) {
      const row = ui.locator('.m-check').filter({ has: ui.locator('code', { hasText: new RegExp('^' + name + '$') }) });
      if (name === 'quic-datagram') assert.match(await row.textContent(), /quicgram/);
      await row.locator('input').check();
    }
    assert.equal(await ui.locator('#t-picker-grid input:checked').count(), 7);
    assert.ok(await ui.locator('#t-picker-grid').evaluate(e => e.scrollWidth <= e.clientWidth));
    await ui.locator('[data-scope="all"]').click();
    assert.equal(await ui.locator('#t-picker-box').isVisible(), false);
    assert.ok(await ui.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    assert.deepEqual(faults, []);
    await ui.close();
  }
  await page.goto(base + '/');
  await page.waitForFunction(expected => ['h-ver','f-ver'].every(id =>
    document.getElementById(id)?.textContent === expected
  ), label);
  await page.locator('#nav-manage').click();
  await page.locator('#view-manage').waitFor();
  assert.equal(await page.locator('#m-version').textContent(), 'Running ' + label);
  const csrf = overview.csrf_token;
  assert.ok(typeof csrf === 'string' && csrf.length > 0);
  assert.deepEqual(overview.tunnels, []);
  const directAtlas = { name: 'atlas-bad', role: 'iran', method: 'atlas', reverse: false, direct_l4: true, local_ip: '198.51.100.1', remote_ip: '198.51.100.2' };
  const rejectedAtlas = await request('tunnels', 400, { body: directAtlas, csrf });
  assert.match(rejectedAtlas.error, /reverse|direct/i);
  const body = { format: 'invalid-test-format', tunnels: [] };
  await request('backup/restore', 403, { body });
  const rejected = await request('backup/restore', 400, { body, csrf });
  assert.match(rejected.error, /unsupported backup format/i);
  assert.deepEqual((await request('overview', 200)).tunnels, []);

  const createdAtlas = await request('tunnels', 200, {
    body: { ...directAtlas, name: 'atlas-ui', reverse: true, direct_l4: false, address_family: '4' }, csrf
  });
  assert.equal(createdAtlas.ok, true);
  assert.equal(createdAtlas.stream_listener, true);
  const atlasRuntime = (await request('overview', 200)).tunnels.find(t => t.name === 'atlas-ui');
  assert.equal(atlasRuntime.stream_tls, true);
  const metrics = {
    atlas_path: 'udp', atlas_switches: 3, atlas_buffer_bytes: 2097152, atlas_buffer_limit: 67108864,
    atlas_buffer_peak: 3145728, atlas_backpressure: 4, atlas_memory_limit: 536870912, atlas_udp_queued_bytes: 524288,
  };
  Object.entries(metrics).forEach(([key, value]) => assert.equal(atlasRuntime.status[key], value, key));
  const atlasPage = await context.newPage();
  await atlasPage.setViewportSize({ width: 360, height: 900 });
  await atlasPage.goto(base + '/#/tunnels');
  const metricsLabel = atlasPage.getByRole('article', { name: 'atlas-ui' }).locator('.atlas-resources');
  await metricsLabel.waitFor();
  assert.equal(await metricsLabel.textContent(),
    'Atlas TCP buffer 2 MiB / 64 MiB · TCP peak 3 MiB · Backpressure 4 · UDP queued 512 KiB · Go memory target 512 MiB');
  assert.ok(await atlasPage.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await atlasPage.close();

  assert.equal((await request('logout', 200, { body: {}, csrf })).ok, true);
  assert.equal((await request('session', 200)).authenticated, false);
  await request('overview', 401);
} finally {
  await browser.close();
}
