// Browser regression test with a private in-memory API fixture and fake records.
const assert = require('node:assert/strict');
const path = require('node:path');
const { chromium } = require('playwright');

const files = {'/':'index.html','/app.js':'app.js','/style.css':'style.css','/mark.svg':'mark.svg'};
(async()=>{
  const browser=await chromium.launch({headless:true});
  try{
    const page=await browser.newPage({viewport:{width:375,height:820}});
    const errors=[];page.on('pageerror',err=>errors.push(err.message));page.setDefaultTimeout(6000);
    await page.clock.install();
    const state={bound:true,authenticated:false,time:1800000000,locked:0,used:false};
    let requests=[{id:'internal-request-id',summary:'请求查看账号记录「Mail」',purpose:'核实用户刚才提到的邮件账号',account:{name:'Mail',url:'https://mail.example.test',username:'demo'},remaining:100}];
    const calls=[];
    await page.route('**/*',async route=>{
      const u=new URL(route.request().url());if(u.origin!=='http://vault.test')return route.abort();
      if(files[u.pathname])return route.fulfill({path:path.join(__dirname,'../web',files[u.pathname])});
      if(u.pathname==='/import'){
        const raw=route.request().postDataBuffer().toString();const fileCount=(raw.match(/filename=/g)||[]).length;
        calls.push({op:'import',fileCount});return route.fulfill({json:{added:2,duplicates:1,skipped:2,issues:['文件 1：第 50 条记录缺少必填内容或字段超长，已跳过'],files:fileCount}});
      }
      if(u.pathname!=='/api')return route.abort();
      const q=route.request().postDataJSON();calls.push(q);
      if(q.op==='status')return route.fulfill({json:state});
      if(q.op==='touch')return route.fulfill({json:{authenticated:true}});
      if(q.op==='login'){state.authenticated=true;state.used=true;return route.fulfill({json:{expiresIn:900},headers:{'Set-Cookie':'tv_session=test-session; HttpOnly; SameSite=Strict; Path=/'}})}
      if(q.op==='logout'){state.authenticated=false;return route.fulfill({json:{loggedOut:true}})}
      if(q.op==='list')return route.fulfill({json:{items:[{id:'A'.repeat(32),name:'Mail',username:'demo'}]}});
      if(q.op==='get')return route.fulfill({json:{record:{name:'Mail',url:'https://mail.example.test',username:'demo',password:'fake-only',note:'fixture'}}});
      if(q.op==='requests')return route.fulfill({json:{items:requests}});
      if(q.op==='allow'){requests=[];return route.fulfill({json:{approved:true}})}
      if(q.op==='deny'){requests=[];return route.fulfill({json:{denied:true}})}
      if(q.op==='ask'){requests=[{id:'second-internal-id',summary:'请求查看全部 1 条记录的账号与密码',purpose:'核对用户要求的密码库迁移',account:{},remaining:100}];return route.fulfill({json:{asked:true}})}
      if(q.op==='add'||q.op==='update'||q.op==='delete'||q.op==='export')return route.fulfill({json:{added:1,csv:'name,url,username,password,note\n',count:1}});
      return route.fulfill({status:400,json:{error:'unexpected test call'}});
    });
    const $=s=>page.locator(s);const fits=async()=>assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'page overflows viewport');
    await page.goto('http://vault.test/');await $('#code').waitFor();
    assert(await $('nav').isHidden());
    await $('#code').fill('123456');await $('button[type=submit]').click();await $('#list').waitFor();
    assert(await $('nav').isVisible());await fits();
    assert.match(await $('.masked').textContent(),/••••/);
    await $('.record-actions button').first().click();await page.getByText('密码：fake-only').waitFor();
    assert(!calls.at(-1).code,'reading a password after login must not send another TOTP');
    await page.clock.runFor(121000);await page.getByText(/密码：••••/).waitFor();
    await page.locator('[data-tab=transfer]').click();await $('#files').waitFor();
    assert(await $('#files').getAttribute('multiple')!==null);
    const one=Buffer.from('name,url,username,password,note\nA,https://a.test,u,fake,\n');
    const two=Buffer.from('name,url,username,password,note\nB,https://b.test,u,fake,\n');
    await $('#files').setInputFiles([{name:'one.csv',mimeType:'text/csv',buffer:one},{name:'two.csv',mimeType:'text/csv',buffer:two}]);
    await $('button[type=submit]').click();await page.getByText(/新增 2 条/).waitFor();
    assert.match(await $('#issueList').textContent(),/第 50 条记录/);
    const importCall=calls.findLast(q=>q.op==='import');assert(importCall);assert.equal(importCall.fileCount,2);assert(!importCall.code);
    await page.locator('[data-tab=assistant]').click();await $('.request-card').waitFor();
    const requestCard=$('.request-card');assert.match(await requestCard.textContent(),/用途：核实用户刚才提到的邮件账号/);
    assert(!await requestCard.textContent().then(t=>t.includes('internal-request-id')),'internal identifiers must stay hidden');
    await requestCard.getByRole('button',{name:'询问'}).click();await requestCard.locator('textarea').fill('请说明为什么需要读取这个账号');
    await page.clock.runFor(4000);assert.equal(await requestCard.locator('textarea').inputValue(),'请说明为什么需要读取这个账号');
    await requestCard.getByRole('button',{name:'发送追问'}).click();
    assert(calls.some(q=>q.op==='ask'&&q.response==='请说明为什么需要读取这个账号'));
    await page.locator('[data-tab=assistant]').click();await $('.request-card').waitFor();await $('.request-card').getByRole('button',{name:'允许',exact:true}).click();
    assert(calls.some(q=>q.op==='allow'));
    requests=[{id:'stale-internal-id',summary:'请求查看的账号记录已删除',purpose:'读取原有账号',stale:true,accounts:[],remaining:100}];
    await page.clock.runFor(4000);await page.getByText(/记录已变化或删除/).waitFor();
    assert(await $('.request-card').getByRole('button',{name:'允许',exact:true}).isDisabled());
    assert(!calls.some(q=>q.op==='allow'&&q.id==='stale-internal-id'));
    await page.clock.runFor(16*60*1000);await $('#code').waitFor();assert(await $('nav').isHidden(),'idle timeout should clear the authenticated UI');
    await $('#code').fill('654321');await $('button[type=submit]').click();await $('#list').waitFor();
    await $('#clear').click();await $('#code').waitFor();assert(calls.some(q=>q.op==='logout'));
    assert.deepEqual(errors,[]);
    console.log('PASS web login session, hidden password view, multi-file import and assistant decisions');
  }finally{await browser.close()}
})().catch(err=>{console.error(err);process.exitCode=1});
