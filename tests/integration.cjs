// Run with Node.js, Go and Playwright Chromium. Uses two real TOTP rotations.
// A port, a new database and the Go binary are all private to this test run.
'use strict';
const assert = require('node:assert/strict');
const {execFileSync, spawn} = require('node:child_process');
const {createHmac} = require('node:crypto');
const {once} = require('node:events');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const {setTimeout: delay} = require('node:timers/promises');
const {chromium} = require('playwright');

async function run(root, browser) {
  const binary = path.join(root, process.platform === 'win32' ? 'test.exe' : 'test');
  execFileSync('go', ['build', '-trimpath', '-o', binary, '.'], {
    cwd:path.join(__dirname,'..'), stdio:'inherit'
  });
  // The restore guard must fail closed and must not seed missing files.
  assert.throws(() => execFileSync(binary, [
    '-init-only','-require-existing','-data',path.join(root,'missing-data'),
    '-keys',path.join(root,'missing-keys')
  ], {stdio:'ignore'}));
  assert(!fs.existsSync(path.join(root,'missing-data')));
  assert(!fs.existsSync(path.join(root,'missing-keys')));

  const probe = net.createServer();
  probe.listen(0,'127.0.0.1');
  await once(probe,'listening');
  const port = String(probe.address().port);
  const origin = 'http://127.0.0.1:'+port;
  const keys = path.join(root,'keys');
  const data = path.join(root,'data');
  // Keep the port occupied. Offline initialization and validation must both
  // succeed without binding HTTP, and verification must preserve all files.
  const init = ['-init-only','-port',port,'-keys',keys,'-data',data];
  const verify = [...init,'-require-existing'];
  try {
    execFileSync(binary,init,{timeout:10000});
    const files = [path.join(data,'vault.enc'),path.join(keys,'master.key'),path.join(keys,'setup.txt')];
    const before = files.map(file=>fs.readFileSync(file));
    assert.equal(execFileSync(binary,verify,{timeout:10000}).length,0);
    files.forEach((file,i)=>assert(fs.readFileSync(file).equals(before[i])));
    console.log('PASS offline initialization and verification without listening or rewriting vault files');
  } finally {
    probe.close();
    await once(probe,'close');
  }
  let server;

  async function start() {
    server = spawn(binary,['-port',port,'-keys',keys,'-data',data],{
      stdio:['ignore','pipe','inherit']
    });
    // Wait for this specific child to own the listener before sending requests.
    const output = await Promise.race([
      once(server.stdout,'data'),
      once(server,'exit').then(()=>{throw new Error('Test server did not start')})
    ]);
    assert(output[0].toString().includes(origin));
  }
  async function stop() {
    if(server && server.exitCode===null && server.signalCode===null) {
      const exited = once(server,'exit');
      server.kill();
      await exited;
    }
  }
  function tool(name,args,expectError=false) {
    const requests = [
      {id:1,method:'initialize',params:{protocolVersion:'2025-06-18',
        capabilities:{},clientInfo:{name:'integration',version:'1'}}},
      {method:'notifications/initialized'},
      {id:2,method:'tools/call',params:{name,arguments:args}}
    ];
    const input = requests.map(q=>JSON.stringify({jsonrpc:'2.0',...q})).join('\n')+'\n';
    const lines = execFileSync(binary,['-mcp','-port',port],{
      input,encoding:'utf8',timeout:10000
    }).trim().split('\n');
    assert.equal(lines.length,2);
    assert.equal(JSON.parse(lines[0]).result.serverInfo.name,'totp-vault');
    const {id,result} = JSON.parse(lines[1]);
    assert.equal(id,2);
    assert.equal(result.isError,expectError);
    if(!expectError) return JSON.parse(result.content[0].text);
  }

  try {
    await start();
    const page = await browser.newPage();
    const errors = [];
    page.on('pageerror',e=>errors.push(e.message));
    await page.route('**/*',route=>new URL(route.request().url()).origin===origin
      ? route.continue() : route.abort());
    const submit = page.locator('button[type=submit]');
    page.setDefaultTimeout(10000);
    await page.goto(origin);
    await page.fill('#proof',fs.readFileSync(path.join(keys,'setup.txt'),'utf8').trim());
    await submit.click();
    await page.check('input[type=checkbox]');
    // Independently compute the current code for the newly created fixture.
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const seed = await page.textContent('#secret');
    const bits = Array.from(seed,s=>alphabet.indexOf(s).toString(2).padStart(5,'0')).join('');
    const key = Buffer.from(bits.match(/.{8}/g).map(byte=>parseInt(byte,2)));
    async function authorize() {
      await page.waitForSelector('button[type=submit]:enabled',{timeout:40000});
      const remaining = 30000-Date.now()%30000;
      if(remaining<4000) await delay(remaining+200);
      const counter = Buffer.alloc(8);
      counter.writeBigUInt64BE(BigInt(Math.floor(Date.now()/30000)));
      const hash = createHmac('sha1',key).update(counter).digest();
      const n = hash.readUInt32BE(hash[19]&15)&0x7fffffff;
      await page.fill('#code',String(n%1000000).padStart(6,'0'));
      await submit.click();
      await page.waitForSelector('#new');
    }
    await authorize();
    assert(!fs.existsSync(path.join(keys,'setup.txt')));
    console.log('PASS headless web pairing in fresh test vault');

    async function approve(request,expected) {
      const {ticket,reference} = request;
      assert.deepEqual(tool('vault_collect',{ticket}),{pending:true});
      await page.click('[data-tab=assistant]');
      await page.fill('#ref',reference);
      await submit.click();
      const preview = await page.textContent('#target');
      assert(preview.includes(reference) && preview.includes(expected));
      assert(!preview.includes(ticket));
      await authorize();
      const out = tool('vault_collect',{ticket});
      tool('vault_collect',{ticket},true);
      return out;
    }
    const fixture = {name:'Example',url:'https://example.test/',username:'demo',
      password:'fake-only',note:'测试\nsecond line'};
    const {id} = await approve(tool('vault_add',fixture),fixture.name);
    assert.match(id,/^[A-Z2-7]{32}$/);
    console.log('PASS stdio add and one-time collection after web approval');
    const pending = tool('vault_list',{});
    await stop();
    assert.equal(execFileSync(binary,verify,{timeout:10000}).length,0);
    assert(!fs.existsSync(path.join(keys,'setup.txt')));
    await start();
    await page.reload();
    await page.waitForSelector('#new');
    tool('vault_collect',{ticket:pending.ticket},true);
    const read = await approve(tool('vault_get',{id}),id);
    assert.deepEqual(read.record,fixture);
    assert.deepEqual(errors,[]);
    console.log('PASS restart, pending request cancellation and separately approved stdio read');
  } finally {
    await stop();
  }
}

(async()=>{
  const browser = await chromium.launch({headless:true});
  try {
    const root = fs.mkdtempSync(path.join(os.tmpdir(),'totp-vault-integration-'));
    try {await run(root,browser)}
    finally {fs.rmSync(root,{recursive:true})}
  } finally {await browser.close()}
})().catch(err=>{console.error(err.message);process.exitCode=1});
