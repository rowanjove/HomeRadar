import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_CORE || 'playwright-core');
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH || undefined, headless: true });
try {
  const page = await browser.newPage();
  await page.goto((process.env.HOMENODE_URL || 'http://127.0.0.1:8180') + '/#activity');
  await page.locator('#events-body li').first().waitFor();
  await page.locator('#events-more').click();
  await page.waitForFunction(() => document.querySelectorAll('#events-body li').length > 50);
  const count = await page.locator('#events-body li').count();
  const name = '自动刷新回归-' + Date.now();
  await page.evaluate(async name => {
    const { devices } = await (await fetch('/api/devices')).json();
    const result = await fetch('/api/device/update', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mac: devices[0].mac, name }) });
    if (!result.ok) throw new Error('Mock update failed');
    const api = performance.getEntriesByType('resource').filter(e => new URL(e.name).pathname === '/js/api.js');
    if (api.length !== 1) throw new Error('Expected one shared API module');
    const { refresh } = await import(api[0].name);
    await refresh('recent', true, true);
  }, name);
  await page.locator('#events-body').getByText(name, { exact: true }).waitFor();
  assert.ok(await page.locator('#events-body li').count() >= count);
  await page.locator('#event-type').selectOption('automation');
  await page.waitForFunction(() => [...document.querySelectorAll('#events-body .event-meta span')].every(n => n.textContent === '自动化'));
  assert.equal(await page.locator('#events-body').getByText(name, { exact: true }).count(), 0);
  console.log('PASS: paginated activity refresh preserves history and filters');
} finally { await browser.close(); }
