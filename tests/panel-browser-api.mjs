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
    assert.equal(result.status, status, route);
    return result.json;
  }

  await request('overview', 401);
  assert.equal((await request('login', 200, { body: { code } })).ok, true);
  assert.equal((await request('session', 200)).authenticated, true);
  assert.ok((await context.cookies(base + '/')).some(c => c.httpOnly && c.sameSite === 'Strict'));

  const overview = await request('overview', 200);
  assert.equal(overview.version, version);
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
  const body = { format: 'invalid-test-format', tunnels: [] };
  await request('backup/restore', 403, { body });
  const rejected = await request('backup/restore', 400, { body, csrf });
  assert.match(rejected.error, /unsupported backup format/i);
  assert.deepEqual((await request('overview', 200)).tunnels, []);

  assert.equal((await request('logout', 200, { body: {}, csrf })).ok, true);
  assert.equal((await request('session', 200)).authenticated, false);
  await request('overview', 401);
} finally {
  await browser.close();
}
