// Run with Node and Playwright (Chromium). All requests stay inside this test.
const assert = require('node:assert/strict');
const path = require('node:path');
const { chromium } = require('playwright');

const fixtures = {
  list: {items:[{id:'A'.repeat(32), name:'Demo'.repeat(50)}]},
  get: {record:{name:'Demo', url:'https://example.test', username:'Demo account', password:'fake-only', note:'Test note'}},
  import: {added:1, skipped:0},
  preview: {action:'list',remaining:12},
};
const files = {'/':'index.html','/app.js':'app.js','/style.css':'style.css','/mark.svg':'mark.svg'};

async function run(browser) {
  const page = await browser.newPage({viewport:{width:375,height:800}});
  const errors = [];
  page.on('pageerror', err=>errors.push(err.message));
  page.setDefaultTimeout(6000);
  await page.clock.install();
  const state = {time:1800000000, bound:false, locked:17, used:false};
  const calls = [];
  let delayList, busy = false;
  await page.route('**/*',async route=>{
    const u = new URL(route.request().url());
    if(u.origin !== 'http://vault.test') return route.abort();
    if(files[u.pathname]) return route.fulfill({path:path.join(__dirname,'../web',files[u.pathname])});
    if(u.pathname !== '/api') return route.abort();
    const q = route.request().postDataJSON();
    if(q.op === 'status') return route.fulfill({json:state});
    calls.push(q);
    if(q.op === 'list' && delayList) await delayList;
    if(busy) return route.fulfill({status:503});
    return route.fulfill({json:fixtures[q.op] || {}});
  });
  const $ = selector => page.locator(selector);
  const submit = $('button[type=submit]');
  const next = async () => {
    await $('#code').fill('123456');
    await submit.click();
  };
  const hide = async hidden => page.evaluate(value=>{
    Object.defineProperty(document,'hidden',{configurable:true,value});
    document.dispatchEvent(new Event('visibilitychange'));
  },hidden);
  const fits = async () => {
    assert(await page.evaluate(()=>document.documentElement.scrollWidth <= window.innerWidth),
      'page should fit the viewport');
  };
  const tab = async name => $('[data-tab='+name+']').click();

  await page.goto('http://vault.test/');
  await $('#proof').waitFor();
  assert(await submit.isDisabled());
  assert.match(await $('.timer').textContent(),/锁定/);
  await fits();
  await page.clock.fastForward(18000);
  assert(await submit.isEnabled());
  state.locked = 0;
  await $('#proof').fill('fixture');
  await hide(true);
  assert.equal(await $('#proof').inputValue(),'');
  state.bound = true;
  state.used = true;
  await hide(false);
  await $('#import').waitFor();
  assert(await submit.isDisabled());
  assert.match(await $('.timer').textContent(),/下个码/);
  await page.clock.fastForward(31000);
  assert(await submit.isEnabled());
  state.used = false;

  await $('#import').click();
  await $('#file').waitFor();
  assert(await $('#in').isDisabled());
  assert(await $('#out').isEnabled());
  await fits();
  const file = buffer => $('#file').setInputFiles({name:'demo.csv',mimeType:'text/csv',buffer});
  await file(Buffer.from([0xff]));
  await next();
  await $('.error').waitFor();
  assert.match(await $('.error').textContent(),/UTF-8/);
  assert.equal(calls.length,0);
  const csv = 'url,username,password\nhttps://example.test,demo,fake-only\n';
  await file(Buffer.from(csv));
  await next();
  await $('#new').waitFor();
  assert.equal(calls.at(-1).op,'import');
  assert.equal(calls.at(-1).csv,csv);
  await $('#new').click();
  await $('#generate').click();
  assert.equal((await $('#password').inputValue()).length,24);
  await hide(true);
  assert.equal(await $('#password').count(),0);
  await hide(false);

  busy = true;
  await next();
  await $('.error').waitFor();
  assert.match(await $('.error').textContent(),/繁忙/);
  busy = false;
  await next();
  await $('.item').click();
  await fits();
  await next();
  await $('#fields .value').first().waitFor();
  assert.match(await $('#fields').textContent(),/fake-only/);
  assert.match(await $('#remaining').textContent(),/^\d+$/);
  await page.clock.fastForward(31000);
  assert.equal(await $('#fields').count(),0);
  assert(!((await $('body').textContent()).includes('fake-only')));

  let release;
  delayList = new Promise(resolve=>{release=resolve});
  const pending = page.waitForRequest(r=>r.method()==='POST' && r.postDataJSON().op==='list');
  await next();
  await pending;
  await hide(true);
  await hide(false);
  const received = page.waitForResponse(r=>r.request().method()==='POST' && r.request().postDataJSON().op==='list');
  release();
  await (await received).finished();
  await tab('assistant');
  await $('#ref').fill('A'.repeat(12));
  await submit.click();
  await $('#target').waitFor();
  assert.match(await $('#target').textContent(),/AAAAAAAAAAAA/);
  assert(Number(await $('#remaining').textContent())<=12);
  await page.clock.fastForward(13000);
  assert.equal(await $('#target').count(),0);
  assert.match(await $('#toast').textContent(),/过期/);
  await tab('vault');
  await $('#new').waitFor();
  assert.equal(await $('#list').count(),0);
  await page.setViewportSize({width:1200,height:850});
  await fits();
  assert.deepEqual(errors,[]);
}

(async()=>{
  const browser = await chromium.launch({headless:true});
  try {
    await run(browser);
    console.log('PASS web forms, import, timers, visibility and pending requests');
  } finally {await browser.close()}
})().catch(err=>{console.error(err);process.exitCode=1});
