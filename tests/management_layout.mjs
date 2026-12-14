import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {mkdir} from 'node:fs/promises';
const {chromium}=createRequire(import.meta.url)(process.env.PLAYWRIGHT_CORE || 'playwright-core');
const out=process.env.HOMENODE_TEST_OUTPUT || '.test-output/layout';
await mkdir(out,{recursive:true});
const base=process.env.HOMENODE_URL || 'http://127.0.0.1:8180';
assert.equal(new URL(base).hostname,'127.0.0.1');
const browser=await chromium.launch({headless:true,executablePath:process.env.CHROMIUM_PATH});
try {
  for (const width of [320,390,768,1024,1440]) {
    const page=await browser.newPage({viewport:{width,height:900},locale:'zh-CN'});
    page.setDefaultTimeout(4500);
    const errors=[];
    page.on('pageerror',e=>errors.push(e.message));
    page.on('response',r=>{if(r.status()>=400) errors.push([r.status(),new URL(r.url()).pathname])});
    for (const view of ['automation','proxy','agent','system','services','network']) {
      await page.goto(base+'/#'+view);
      await page.locator('main[data-view="'+view+'"] '+(view==='network'?'.quality-history':'.ops-sync')).waitFor();
      await page.evaluate(()=>document.fonts.ready);
      const issues=await page.evaluate(()=>[document.documentElement.scrollWidth-innerWidth,
        ...[...document.querySelectorAll('main button,main select,main input,main textarea')].filter(el=>{
          const r=el.getBoundingClientRect();return r.width && (r.left < -1 || r.right > innerWidth+1)
        }).map(e=>e.tagName+' '+e.className)]);
      assert.deepEqual(issues,[0],view+' '+width+': '+issues.join(','));
      if (width <= 390 && ['agent','system'].includes(view)) {
        const controls = await page.locator('main label.ops-check').evaluateAll(labels => labels.map(label => {
          const r=label.getBoundingClientRect(), input=label.querySelector('input').getBoundingClientRect();
          return r.height >= 44 && input.width >= 16 && Math.abs(input.left-r.left)<2;
        }));
        assert.deepEqual(controls, view==='agent' ? [true] : [true,true]);
      }
      if([390,1440].includes(width)) await page.screenshot({path:out+'/'+view+'-v2-'+width+'.png',fullPage:true,animations:'disabled'});
    }
    assert.deepEqual(errors,[]);
    console.log('PASS',width,'6 routes');
    await page.close();
  }
} finally {await browser.close()}
