// End-to-end test with a private temporary vault, local server and headless browser.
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

async function run(root,browser){
  const binary=path.join(root,process.platform==='win32'?'test.exe':'test');
  execFileSync('go',['build','-trimpath','-o',binary,'.'],{cwd:path.join(__dirname,'..'),stdio:'inherit'});
  assert.throws(()=>execFileSync(binary,['-init-only','-require-existing','-data',path.join(root,'missing-data'),'-keys',path.join(root,'missing-keys')],{stdio:'ignore'}));
  assert(!fs.existsSync(path.join(root,'missing-data'))&&!fs.existsSync(path.join(root,'missing-keys')));
  const probe=net.createServer();probe.listen(0,'127.0.0.1');await once(probe,'listening');
  const port=String(probe.address().port),origin='http://127.0.0.1:'+port,keys=path.join(root,'keys'),data=path.join(root,'data');
  const init=['-init-only','-port',port,'-keys',keys,'-data',data],verify=[...init,'-require-existing'];
  try{execFileSync(binary,init,{timeout:10000});assert.equal(execFileSync(binary,verify,{timeout:10000}).length,0)}finally{probe.close();await once(probe,'close')}
  let server;
  async function start(){
    server=spawn(binary,['-port',port,'-keys',keys,'-data',data],{stdio:['ignore','pipe','inherit']});
    const output=await Promise.race([once(server.stdout,'data'),once(server,'exit').then(()=>{throw new Error('Test server did not start')})]);
    assert(output[0].toString().includes(origin));
  }
  async function stop(){if(server&&server.exitCode===null&&server.signalCode===null){const exited=once(server,'exit');server.kill();await exited}}
  function tool(name,args,expectError=false){
    const requests=[{id:1,method:'initialize',params:{protocolVersion:'2025-06-18',capabilities:{},clientInfo:{name:'integration',version:'1'}}},{method:'notifications/initialized'},{id:2,method:'tools/call',params:{name,arguments:args}}];
    const input=requests.map(q=>JSON.stringify({jsonrpc:'2.0',...q})).join('\n')+'\n';
    const lines=execFileSync(binary,['-mcp','-port',port],{input,encoding:'utf8',timeout:20000}).trim().split('\n');
    assert.equal(lines.length,2);assert.equal(JSON.parse(lines[0]).result.serverInfo.name,'totp-vault');
    const {id,result}=JSON.parse(lines[1]);assert.equal(id,2);assert.equal(result.isError,expectError);
    if(!expectError)return JSON.parse(result.content[0].text);
  }
  const page=await browser.newPage();const errors=[];page.on('pageerror',e=>errors.push(e.message));page.setDefaultTimeout(12000);
  await page.route('**/*',route=>new URL(route.request().url()).origin===origin?route.continue():route.abort());
  const submit=page.locator('button[type=submit]');
  async function code(seed){
    const wait=30000-Date.now()%30000;await delay(wait+150);
    const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';const bits=Array.from(seed,s=>alphabet.indexOf(s).toString(2).padStart(5,'0')).join('');
    const key=Buffer.from(bits.match(/.{8}/g).map(byte=>parseInt(byte,2)));
    const counter=Buffer.alloc(8);counter.writeBigUInt64BE(BigInt(Math.floor(Date.now()/30000)));
    const hash=createHmac('sha1',key).update(counter).digest(),offset=hash[19]&15,n=hash.readUInt32BE(offset)&0x7fffffff;
    return String(n%1000000).padStart(6,'0');
  }
  async function submitCode(seed){await page.waitForSelector('#code');await page.fill('#code',await code(seed));await submit.click()}
  try{
    await start();await page.goto(origin);
    await page.fill('#proof',fs.readFileSync(path.join(keys,'setup.txt'),'utf8').trim());await submit.click();await page.check('input[type=checkbox]');
    const seed=await page.textContent('#secret');await submitCode(seed);await page.waitForSelector('#code');
    await submitCode(seed);await page.locator('#list').waitFor();assert(!fs.existsSync(path.join(keys,'setup.txt')));
    console.log('PASS local pairing and one-time-code login session');

    await page.locator('[data-tab=plus]').click();await page.fill('#name','Example');await page.fill('#url','https://example.test/');await page.fill('#username','demo');await page.fill('#password','fake-only');await submit.click();
    await page.locator('.record-item').waitFor();assert(!await page.locator('#code').count());
    const firstRow=page.locator('.record-item').filter({hasText:'Example'});await firstRow.locator('.record-actions button').first().click();await page.getByText('密码：fake-only').waitFor();
    console.log('PASS multiple CRUD and password reveal operations in one session without another OTP');

    const header='name,url,username,password,note\n';let csv=header;
    for(let i=0;i<55;i++){
      if(i===49)csv+='Service 50,https://fifty.example.test,user-50,fake-only\n';
      else csv+=`Service ${i},https://import.example.test/${i},user-${i},fake-only,\n`;
    }
    const duplicate=header+'Other label,https://import.example.test/0/,user-0,new-password,\nNew,https://new.example.test,new-user,fake-only,\n';
    await page.locator('[data-tab=transfer]').click();await page.locator('#files').setInputFiles([{name:'chrome.csv',mimeType:'text/csv',buffer:Buffer.from(csv)},{name:'second.csv',mimeType:'text/csv',buffer:Buffer.from(duplicate)}]);await submit.click();
    await page.getByText(/新增 56 条/).waitFor();await page.locator('#showVault').click();await page.locator('#count').waitFor();assert.match(await page.locator('#count').textContent(),/57 条/);
    await page.locator('#search').fill('Service 50');
    const row50=page.locator('.record-item').filter({hasText:'Service 50'});assert(await row50.count());
    console.log('PASS two-file import, Chrome short row 50, site/account deduplication and list');

    const addition={name:'Assistant added',url:'https://assistant.example.test',username:'assistant-user',password:'fake-only',purpose:'user requested a test record'};
    const request=tool('vault_add',addition);assert(!('reference'in request));assert.match(request.instructions,/shown directly/);
    await page.locator('[data-tab=assistant]').click();const addCard=page.locator('.request-card').filter({hasText:'Assistant added'});await addCard.waitFor();assert.match(await addCard.textContent(),/用途：user requested a test record/);assert(!/^[A-Z2-7]{12}$/.test(await addCard.textContent()));
    await addCard.getByRole('button',{name:'允许',exact:true}).click();const added=tool('vault_collect',{ticket:request.ticket});assert.match(added.id,/^[A-Z2-7]{32}$/);
    const allReq=tool('vault_get_all',{purpose:'user explicitly requested the complete vault for a migration'});
    const allCard=page.locator('.request-card').filter({hasText:'全部'});await allCard.waitFor();await allCard.getByRole('button',{name:'允许',exact:true}).click();
    assert.match(await allCard.textContent(),/Example.*demo/s);
    const all=tool('vault_collect',{ticket:allReq.ticket});assert.equal(all.items.length,58);
    assert.equal(all.items.find(x=>x.id===added.id).record.password,'fake-only');
    console.log('PASS direct assistant request display, stated purpose, allow button and explicitly approved all-record request');

    const denyReq=tool('vault_list',{purpose:'test that a user can decline an assistant request'});await page.locator('[data-tab=assistant]').click();await page.locator('.request-card').first().waitFor();await page.locator('.request-card').getByRole('button',{name:'不允许',exact:true}).click();assert.deepEqual(tool('vault_collect',{ticket:denyReq.ticket}),{status:'denied'});
    const askReq=tool('vault_list',{purpose:'test the user clarification path'});await page.locator('[data-tab=assistant]').click();const askCard=page.locator('.request-card').first();await askCard.waitFor();await askCard.getByRole('button',{name:'询问',exact:true}).click();await askCard.locator('textarea').fill('说明你需要这些账号做什么');await askCard.getByRole('button',{name:'发送追问'}).click();assert.deepEqual(tool('vault_collect',{ticket:askReq.ticket}),{status:'question',message:'说明你需要这些账号做什么'});
    console.log('PASS assistant denial and clarification responses');

    const pending=tool('vault_list',{purpose:'verify restart discards requests'});
    await stop();assert.equal(execFileSync(binary,verify,{timeout:10000}).length,0);await start();await page.reload();await page.locator('#code').waitFor();
    tool('vault_collect',{ticket:pending.ticket},true);
    await submitCode(seed);await page.locator('#list').waitFor();assert.deepEqual(errors,[]);
    console.log('PASS session and queued request are cleared on restart; original data remains readable');
  }finally{await stop();await page.close()}
}

(async()=>{const browser=await chromium.launch({headless:true});try{const root=fs.mkdtempSync(path.join(os.tmpdir(),'totp-vault-integration-'));try{await run(root,browser)}finally{fs.rmSync(root,{recursive:true})}}finally{await browser.close()}})().catch(err=>{console.error(err);process.exitCode=1});
