import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const { chromium } = createRequire(import.meta.url)(process.env.PLAYWRIGHT_CORE || 'playwright-core');
const base = process.env.HOMENODE_URL || 'http://127.0.0.1:8180';
assert.equal(new URL(base).hostname, '127.0.0.1');
const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH,headless:true});
try {
  const page = await browser.newPage({ viewport:{width:1440,height:950} });
  page.setDefaultTimeout(5000);
  const errors = [], posts = [];
  let release, unavailable = false;
  page.on('pageerror', e => errors.push(e.message));
  await page.route('**/*', async route => {
    const req = route.request(), path = new URL(req.url()).pathname;
    if (req.method() !== 'GET') {
      posts.push({path, body:req.postDataJSON(), csrf:req.headers()['x-csrf-token']});
      if (path.endsWith('/checkin/config')) await new Promise(resolve => { release = resolve; });
      return route.fulfill({json:{data:{diff:['test preview']}}});
    }
    if (path.endsWith('/proxy/overview') && unavailable) {
      const response = await route.fetch(), json = await response.json();
      Object.assign(json.data.groups[0], {default:'HK-01',runtime_now:null,selectable:false,choices:[]});
      return route.fulfill({json});
    }
    if (path.endsWith('/automation/overview')) {
      const response = await route.fetch(), json = await response.json();
      json.data.managed_jobs = [{task_id:'demo-test', display_name:'demo', script_name:'test.sh',
        args:['one','two words'], cpu_weight:44, io_weight:25, randomized_delay_sec:100, persistent:true,
        enabled:false, network_scope:'local', updated_at:'test-update'}];
      return route.fulfill({json});
    }
    if (path.endsWith('/automation/scripts')) return route.fulfill({json:{data:{scripts:[{name:'test.sh'}]}}});
    if (path.endsWith('/network/quality')) {
      const win = new URL(req.url()).searchParams.get('window');
      const ts = Math.floor(Date.now()/1000);
      if (win === '24h') await new Promise(resolve => setTimeout(resolve, 300));
      return route.fulfill({json:{data:{window:win,series:[{ts:ts-60,gw_rtt_avg:3},{ts,gw_rtt_avg:win==='7d'?42:7}]}}});
    }
    if (path === '/api/v2/bootstrap') {
      const response = await route.fetch(), json = await response.json();
      assert.equal(json.data.auth_required,false);
      json.data.csrf_token = 'test-session';
      return route.fulfill({json});
    }
    return route.continue();
  });
  for (const [view,id,path] of [['agent','agent-cfg-form','/api/v2/agent/config'],['system','gov-form','/api/v2/system/governance']]) {
    await page.goto(base + '/#' + view);
    const form = page.locator('#'+id);
    await form.waitFor();
    if (view === 'agent') await form.locator('[name=gemini_key]').fill('dummy-only');
    const n=posts.length;
    await form.evaluate(f => {f.requestSubmit();f.requestSubmit()});
    await page.waitForFunction(id => !document.getElementById(id)?.dataset.saving,id);
    assert.equal(posts.length,n+1);
    assert.equal(posts[n].path,path);
    assert.equal(posts[n].csrf,'test-session');
    if (view === 'agent') assert.equal(posts[n].body.env_secrets.GEMINI_API_KEY,'dummy-only');
    else assert.equal(posts[n].body.throttle_mem_mb,100);
    assert.equal(new URL(page.url()).search,'');
    assert.equal(await page.locator('#ops-root main, main h1').count(),1);
  }
  await page.goto(base+'/#proxy');
  await page.locator('[data-proxy-edit]').first().waitFor();
  const refreshed = page.waitForResponse(r => r.url().endsWith('/proxy/overview?refresh=1'));
  await page.click('[data-refresh]');
  await refreshed;
  await page.click('[data-proxy-edit]');
  const form = page.locator('#ops-node-form');
  const save = form.locator('[type=submit]');
  await save.click();
  await form.locator('#node-preview-box p').waitFor();
  await form.locator('[name=server]').fill('changed.example.test');
  assert.equal(await form.locator('#node-preview-box p').count(),0);
  await save.click();
  await form.locator('#node-preview-box p').waitFor();
  await save.click();
  await form.waitFor({state:'detached'});
  assert.deepEqual(posts.slice(-3).map(p => p.path.split('/').pop()),['preview','preview','apply']);
  assert.deepEqual(posts.at(-2).body,posts.at(-1).body);
  await page.locator('#ops-root [data-proxy-edit]').first().waitFor();
  await page.locator('[data-proxy-select]').selectOption('Auto');
  await page.locator('#ops-root:not([aria-busy]) [data-proxy-select]').waitFor();
  assert.deepEqual(posts.at(-1).body, {group:'Default Proxy', node:'Auto', expected_now:'HK-01'});
  unavailable = true;
  await page.click('[data-refresh]');
  await page.getByText('无法确认运行中的策略组或成员', {exact:false}).waitFor();
  assert.equal(await page.locator('[data-proxy-select]').count(),0);
  assert.match(await page.locator('.mesh-node-meta').first().innerText(),/当前生效：—/);
  await page.goto(base+'/#automation');
  await page.click('[data-job-edit]');
  await page.fill('#ops-job-form [name=display_name]','changed');
  await page.click('#ops-job-form [type=submit]');
  await page.locator('#ops-job-form').waitFor({state:'detached'});
  const job=posts.at(-1).body;
  assert.deepEqual(job.args,['one','two words']);
  assert.deepEqual([job.create_only,job.persistent,job.cpu_weight,job.io_weight,job.randomized_delay_sec,job.expected_updated_at],
    [false,true,44,25,100,'test-update']);
  await page.locator('#ops-root:not([aria-busy]) [data-checkin-toggle]').click();
  await page.goto(base+'/#devices');
  await page.locator('.device-row').first().waitFor();
  const done=page.waitForResponse(r => r.url().endsWith('/checkin/config'));
  release();
  await done;
  await page.waitForTimeout(200);
  assert.ok(await page.locator('.device-row').count());
  assert.equal(await page.locator('[data-checkin-toggle]').count(),0);
  await page.goto(base+'/#network');
  await page.click('[data-qwin="24h"]');
  await page.click('[data-qwin="7d"]');
  await page.waitForTimeout(450);
  await page.locator('.quality-history[data-window="7d"]').waitFor();
  assert.match(await page.locator('.quality-history').innerText(),/42/);
  assert.equal(await page.locator('[data-qwin="7d"]').getAttribute('aria-pressed'),'true');
  const recovery = await browser.newPage({viewport:{width:390,height:840}});
  recovery.setDefaultTimeout(5000);
  recovery.on('pageerror', e => errors.push(e.message));
  let attempts = 0;
  await recovery.route('**/ops.js*', route => ++attempts === 1 ? route.abort() : route.continue());
  await recovery.route('**/api/health',async route => {
    const response = await route.fetch(), json = await response.json();
    json.data.resource_level = 'throttled';
    await route.fulfill({json});
  });
  await recovery.goto(base+'/#agent');
  await recovery.locator('#ops-root [data-refresh]').click();
  await recovery.locator('#agent-cfg-form').waitFor();
  assert.equal(attempts,2);
  for (const [view,id] of [['devices','scan-button'],['network','wifi-scan']]) {
    await recovery.goto(base+'/#'+view);
    const btn = recovery.locator('#'+id);
    await btn.filter({hasText:'已暂停扫描'}).waitFor();
    assert.ok(await btn.isDisabled());
  }
  await recovery.close();
  assert.deepEqual(errors,[]);
  console.log('PASS: management forms, shared session, duplicate submission guard, preview, refresh, route races, history');
} finally { await browser.close(); }
