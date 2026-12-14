// Run against the production handler in TestBrowserXGREPeerTransitions.
import { execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFileSync, unlinkSync, writeFileSync } from 'node:fs';

const { chromium } = createRequire(import.meta.url)(process.env.PLAYWRIGHT_PATH || 'playwright');
const { base, code, flag, name, live } = JSON.parse(readFileSync(0, 'utf8'));
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH || undefined, headless: true });
try {
  const page = await browser.newPage({locale: 'en-US'});
  page.setDefaultTimeout(90000);
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
  page.on('response', r => { if (r.status() >= 400) errors.push(r.status() + ' ' + r.url()); });
  page.on('requestfailed', r => errors.push(r.failure()?.errorText + ' ' + r.url()));
  await page.goto(base + '/', {waitUntil: 'domcontentloaded'});
  await page.getByLabel('Login code', {exact:true}).fill(code);
  const overview = () => page.waitForResponse(r => r.url() === base + '/api/overview' && r.ok());
  const first = overview();
  await page.getByRole('button', {name:'Log in',exact:true}).click();
  const tunnel = (await (await first).json()).tunnels[0];
  assert.equal(tunnel.state, 'up');
  if (live) {
    assert.equal(tunnel.local_ip, '2001:db8::1');
    assert.equal(tunnel.remote_ip, '2001:db8::2');
  }
  await page.getByRole('tab', {name:'Tunnels',exact:true}).click();
  const badge = page.getByRole('article', {name,exact:true}).locator('.state');
  await badge.filter({hasText:/^Connected$/}).waitFor();
  await page.mouse.move(80, 80);
  if (live) {
    execFileSync('ip', ['-n', 'kharej', 'link', 'set', 'veth-b', 'down']);
    console.log('After veth down:', execFileSync('ip', ['-n', 'kharej', '-6', '-o', 'addr', 'show', 'dev', 'veth-b'], { encoding: 'utf8' }).trim());
  }
  else unlinkSync(flag);
  try {
    await badge.filter({hasText:/^Awaiting peer$/}).waitFor();
  } finally {
    if (live) {
      execFileSync('ip', ['-n', 'kharej', 'link', 'set', 'veth-b', 'up']);
      const addresses = execFileSync('ip', ['-n', 'kharej', '-6', '-o', 'addr', 'show', 'dev', 'veth-b'], { encoding: 'utf8' });
      const routes = execFileSync('ip', ['-n', 'kharej', '-6', 'route', 'show', 'dev', 'veth-b'], { encoding: 'utf8' });
      console.log('After veth up, IPv6 addresses:', addresses.trim(), 'routes:', routes.trim());
      if (!addresses.includes('2001:db8::2/64')) {
        console.log('Restoring static fixture address removed by link-down');
        execFileSync('ip', ['-n', 'kharej', '-6', 'addr', 'replace', '2001:db8::2/64', 'dev', 'veth-b', 'nodad']);
        console.log('Restored routes:', execFileSync('ip', ['-n', 'kharej', '-6', 'route', 'show', 'dev', 'veth-b'], { encoding: 'utf8' }).trim());
      }
    }
    else writeFileSync(flag, 'up');
  }
  await page.mouse.move(100, 100);
  await badge.filter({hasText:/^Connected$/}).waitFor();
  assert.deepEqual(errors, []);
  await page.close();
  console.log('XGRE+FRP first overview UP, Connected → Awaiting peer → Connected; zero JS, console, request or HTTP errors.');
} finally {
  await browser.close();
}
