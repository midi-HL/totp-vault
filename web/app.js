'use strict';
const $ = s => document.querySelector(s);
const panel = $('#panel');
const tabs = [
  ['vault','密码库',home], ['plus','新增记录',()=>editor()],
  ['transfer','导入导出',()=>transfer()], ['assistant','助手请求',assistant], ['shield','安全设置',security]
];
const icon = name => '<svg class="icon" aria-hidden="true"><use href="#'+name+'"/></svg>';
const card = body => '<div class="card">'+body+'</div>';
const heading = (title,desc) => '<h1>'+title+'</h1><p>'+desc+'</p>';
const submit = label => '<button class="primary full" type="submit">'+label+icon('next')+'</button>';
const gate = label => '<div class="gate"><div class="row"><label for="code">验证器六位码</label><span class="timer" aria-live="off"></span></div><input class="otp" type="text" inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code" maxlength="6" required id="code" placeholder="000000"></div>'+submit(label);
const continueButton = label => '<span class="timer" aria-live="off" hidden></span>'+submit(label);
const form = body => '<form autocomplete="off">'+body+'</form>';
const errorBox = '<p role="alert" class="error" hidden></p>';
let state, delta=0, epoch=0, refreshID=0, deadline=0, sensitive=false, names=[], listUntil=0, requestPoll=0, lastTouch=0, touchBusy=false, needsListReload=false, lastActivity=0;
function render(tab,html,seconds=0){
  if(tab!=='assistant'&&requestPoll){clearInterval(requestPoll);requestPoll=0}
  epoch++;
  sensitive=seconds>0;
  deadline=seconds?Date.now()+seconds*1000:0;
  $('#main').classList.toggle('setup',!state?.bound);
  $('nav').hidden=!state?.bound||!state?.authenticated;
  $('#clear').hidden=!state?.authenticated;
  for(const btn of $('nav').children) btn.classList.toggle('current',btn.dataset.tab===tab);
  panel.innerHTML=html+errorBox;
  tick();
  window.scrollTo(0,0);
}
function tick(){
  const now=Date.now();
  if(state?.authenticated&&lastActivity&&now-lastActivity>=sessionIdleMillis()){state.authenticated=false;hideSensitive();return}
  if(deadline&&now>=deadline){hideSensitive();return}
  const remaining=$('#remaining');
  if(remaining)remaining.textContent=Math.max(0,Math.ceil((deadline-now)/1000));
  const f=$('form'),timer=f?.querySelector('.timer');
  if(!timer||!state)return;
  const t=Math.floor((now+delta)/1000);
  const blocked=state.time+state.locked-t;
  const hasCode=!!$('#code');
  const used=hasCode&&state.used&&Math.floor(t/30)<=Math.floor(state.time/30);
  const sec=30-(t%30);
  timer.hidden=!hasCode&&blocked<=0;
  const text=blocked>0?'锁定 '+blocked+' 秒':used?'下个码还有 '+sec+' 秒':sec+' 秒后换码';
  if(!timer.hidden&&timer.textContent!==text)timer.innerHTML=icon('clock')+text;
  const button=f.querySelector('button[type=submit]');
  if(button)button.disabled=blocked>0||used||f.dataset.busy==='1';
}
function hideSensitive(){
  names=[];listUntil=0;sensitive=false;deadline=0;panel.replaceChildren();
  if(state?.authenticated){if(!document.hidden){needsListReload=false;home()}else needsListReload=true}else if(state?.bound)loginView();else setup(false);
}
function lock(){hideSensitive()}
async function api(op,args={}){
  let r;
  if(op==='import'){
    const data=new FormData();for(const file of args.files||[])data.append('files',file,file.name);
    r=await fetch('/import',{method:'POST',headers:{'X-Vault':'1'},body:data,cache:'no-store',credentials:'same-origin',redirect:'error'});
  }else{
    r=await fetch('/api',{method:'POST',headers:{'Content-Type':'application/json','X-Vault':'1'},body:JSON.stringify({...args,op}),cache:'no-store',credentials:'same-origin',redirect:'error'});
  }
  if(r.status===503)throw new Error('密码库繁忙，请稍后重试');
  const a=await r.json().catch(()=>{throw new Error('服务响应异常，请刷新并核对操作结果')});
  if(!r.ok){if(r.status===401&&op!=='login'&&state){state.authenticated=false;hideSensitive()}throw new Error(a.error||'操作失败，请稍后重试')}
  return a;
}
async function refresh(){
  const id=++refreshID;
  const next=await api('status');
  if(id!==refreshID)return;
  const wasBound=state?.bound,wasAuth=state?.authenticated;
  state=next;delta=state.time*1000-Date.now();
  if(document.hidden){
    if(state.authenticated){names=[];needsListReload=true;sensitive=false;deadline=0;panel.replaceChildren()}
    return;
  }
  if(!state.bound){if(wasBound==null||wasBound)setup(false);else tick();return}
  if(!state.authenticated){if(wasBound==null||wasAuth===true)loginView();else tick();return}
  if(!wasAuth){lastActivity=Date.now();needsListReload=false;home()}else if(needsListReload){needsListReload=false;home()}else tick();
}
async function touchSession(){
  if(!state?.authenticated||touchBusy||Date.now()-lastTouch<60000)return;
  touchBusy=true;
  try{await api('touch');lastTouch=Date.now()}catch{}finally{touchBusy=false}
}
function showError(err){const p=$('.error');if(p){p.textContent=err.message||'无法连接密码库';p.hidden=false}}
function toast(text){$('#toast')?.remove();const e=document.createElement('div');e.id='toast';e.setAttribute('role','status');e.textContent=text;document.body.append(e);setTimeout(()=>e.remove(),3500)}
function onForm(op,args,done){
  const f=$('form'),current=epoch;
  f.onsubmit=async event=>{
    event.preventDefault();if(f.dataset.busy==='1'||document.hidden)return;
    f.dataset.busy='1';const button=f.querySelector('button[type=submit]');if(button)button.disabled=true;
    $('.error').hidden=true;
    try{
      const values=await args();if(current!==epoch||document.hidden)return;
      if($('#code')){values.code=$('#code').value;$('#code').value=''}
      const a=await api(op,values);if(current!==epoch||document.hidden)return;
      if(values.code){state.used=true;state.time=Math.floor((Date.now()+delta)/1000)}
      done(a,values);
    }catch(err){if(current===epoch)showError(err)}
    finally{
      f.dataset.busy='0';
      try{await refresh()}catch{if(current===epoch)showError(new Error('连接中断，请刷新并核对操作结果'))}
      if(current===epoch)tick();
    }
  };
}
function setup(recover){
  const title=recover?'更换验证器':'绑定身份验证器';
  const desc=recover?'输入上次绑定时保存的恢复码。验证新设备后，旧设备和旧恢复码就会失效。':'用手机上的 Google Authenticator 或其他 TOTP 验证器，为登录密码库生成六位码。';
  const label=recover?'恢复码':'一次性配对码';
  render('shield',card('<div class="stamp">'+icon('shield')+'安全设置</div>'+heading(title,desc)+'<div class="steps"><span>01 核对身份</span><i></i>02 扫码与备份<i></i>03 验证</div>'+form('<label>'+label+'<input id="proof" type="password" autocomplete="off" required maxlength="64" placeholder="粘贴 32 位'+label+'"></label>'+(recover?'':'<p class="note">在运行服务的主机上，从密钥目录的 <code>setup.txt</code> 读取配对码。请勿分享配对码。</p>')+continueButton('继续'))));
  onForm('begin',()=>({proof:$('#proof').value}),a=>pair(a,recover));
}
function pair(a,recover){
  render('shield',card(heading('扫码并备份恢复码','在验证器中点「＋」扫码，或手动添加基于时间的密钥。请在 5 分钟内完成。')+'<div class="pair"><img alt="验证器配对二维码" id="qr"><div><small>手动密钥 · SHA1 / 30 秒</small><code id="secret"></code></div></div><div class="warn">请把以下新恢复码保存在离线安全处。仅本次显示，确认后生效。<div><code id="recovery"></code></div></div>'+form('<label class="actions"><input type="checkbox" required>我已单独保存新恢复码</label>'+gate(recover?'确认更换':'完成绑定'))),300);
  $('#qr').src='data:image/png;base64,'+a.qr;$('#secret').textContent=a.secret;$('#recovery').textContent=a.recovery;
  onForm('confirm',()=>({id:a.id}),()=>{state.bound=true;state.authenticated=false;loginView();toast('已绑定，请使用下一轮新码登录')});
}
function loginView(){
  names=[];listUntil=0;
  render('vault',heading('登录密码库','输入验证器当前六位码。登录后 15 分钟无操作会退出，最长连续使用 8 小时。')+card(form(gate('登录密码库')))+card('<p>验证器不可用时，可以用之前离线保存的恢复码更换验证器。</p><button id="recover">使用恢复码更换验证器</button>'));
  $('#recover').onclick=()=>setup(true);
  onForm('login',()=>({}),()=>toast('登录成功'));
}
async function home(){
  if(!state?.authenticated){loginView();return}
  try{const a=await api('list');names=a.items||[];listUntil=Date.now()+sessionIdleMillis();list()}
  catch(err){if(err.message.includes('登录已过期')){state.authenticated=false;loginView()}else{render('vault',heading('我的密码库','无法读取记录列表。')+card('<button id="retry">重新加载</button>'));$('#retry').onclick=home}}
}
function sessionIdleMillis(){return 15*60*1000}
function list(){
  render('vault',heading('我的密码库','服务名和账号已加载。密码默认隐藏，点击显示可直接查看，无需再次输入验证码。')+card('<input id="search" type="search" placeholder="搜索服务名或账号" aria-label="搜索服务名或账号" autocomplete="off"><small id="count"></small><div id="list" class="list"></div><button id="more" class="full">显示更多</button>'));
  let limit=50;
  const draw=()=>{
    const query=$('#search').value.toLowerCase();const hits=names.filter(n=>(n.name+' '+n.username).toLowerCase().includes(query));
    $('#count').textContent='找到 '+hits.length+' 条记录';$('#list').replaceChildren();
    if(!hits.length){const empty=document.createElement('p');empty.textContent=names.length?'没有找到匹配的服务名或账号。':'密码库还没有记录。你可以新增一条或导入 Google CSV。';$('#list').append(empty)}
    for(const n of hits.slice(0,limit)){
      const row=document.createElement('div');row.className='item record-item';
      const info=document.createElement('div');info.className='record-summary';
      const title=document.createElement('button');title.className='record-title';title.textContent=n.name;title.onclick=()=>select(n);info.append(title);
      const user=document.createElement('small');user.textContent='账号：'+(n.username||'未填写');info.append(user);
      const secret=document.createElement('small');secret.className='masked';secret.textContent='密码：••••••••';secret.dataset.id=n.id;info.append(secret);
      const actions=document.createElement('div');actions.className='row record-actions';
      const reveal=document.createElement('button');let shown=false;reveal.textContent='显示密码';reveal.onclick=async()=>{if(shown){secret.textContent='密码：••••••••';reveal.textContent='显示密码';shown=false;return}const view=epoch;try{const a=await api('get',{id:n.id});if(view!==epoch||!secret.isConnected)return;secret.textContent='密码：'+a.record.password;reveal.textContent='隐藏密码';shown=true;sensitive=true;deadline=Date.now()+120000}catch(e){if(view===epoch)toast(e.message)}};
      const detail=document.createElement('button');detail.textContent='详情';detail.onclick=()=>select(n);
      actions.append(reveal,detail);row.append(info,actions);$('#list').append(row);
    }
    $('#more').hidden=limit>=hits.length;
  };
  $('#search').oninput=()=>{limit=50;draw()};$('#more').onclick=()=>{limit+=50;draw()};draw();
}
function select(n){
  render('vault',heading('查看记录','密码显示 2 分钟，离开此页或点击隐藏即可清除。')+card('<h2 id="name"></h2>'+form(continueButton('显示账号与密码'))+'<div class="actions"><button id="back">返回</button><button id="delete" class="danger">删除记录</button></div>'));
  $('#name').textContent=n.name;$('#back').onclick=home;$('#delete').onclick=()=>removeRecord(n);
  onForm('get',()=>({id:n.id}),a=>detail(n,a.record));
}
function removeRecord(n){
  render('vault',heading('删除记录','删除后无法撤销，请核对服务名。')+card('<h2 id="name"></h2>'+form(continueButton('确认永久删除'))+'<button class="full" id="cancel">取消</button>'));
  $('#name').textContent=n.name;$('#cancel').onclick=home;onForm('delete',()=>({id:n.id}),()=>{toast('已删除');home()});
}
const labels={name:'服务名',url:'网址',username:'账号',password:'密码',note:'备注'};
function detail(n,r){
  render('vault',heading('记录详情','复制后的内容会留在系统剪贴板，请及时清理。')+card('<div class="timer" aria-live="off">'+icon('clock')+'<span id="remaining"></span>秒后隐藏</div><div id="fields"></div><div class="actions"><button id="edit">编辑</button><button id="back">隐藏并返回</button><button class="danger" id="delete">删除</button></div>'),120);
  for(const [k,label] of Object.entries(labels)){
    const el=document.createElement('div');el.className='field';el.innerHTML='<div class="row"><small>'+label+'</small><button class="text">复制</button></div><div class="value"></div>';
    el.querySelector('.value').textContent=r[k]||'—';el.querySelector('button').onclick=async()=>{try{await navigator.clipboard.writeText(r[k]);toast('已复制')}catch{toast('请手动选择并复制')}};$('#fields').append(el);
  }
  $('#back').onclick=home;$('#edit').onclick=()=>editor(n,r);$('#delete').onclick=()=>removeRecord(n);
}
function editor(n,r){
  render('plus',heading(n?'编辑记录':'新增记录',n?'保存后返回密码库。':'服务名和密码必填。')+card(form('<label>服务名 *<input id="name" required maxlength="512" placeholder="例如，个人邮箱"></label><label>网址<input id="url" placeholder="https://"></label><label>账号<input id="username"></label><label>密码 *<input id="password" autocomplete="new-password" type="password" required></label><div class="actions"><button type="button" id="generate">随机生成 24 位</button><button type="button" id="show">显示密码</button></div><label>备注<textarea id="note"></textarea></label>'+continueButton('加密保存'))),n?600:600);
  if(r)for(const k of Object.keys(labels))$('#'+k).value=r[k];const pass=$('#password');
  $('#generate').onclick=()=>{const abc='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%*-_';pass.value=Array.from(crypto.getRandomValues(new Uint8Array(24)),b=>abc[b%64]).join('');toast('已生成，请记得复制或保存')};
  $('#show').onclick=()=>{pass.type=pass.type==='password'?'text':'password';$('#show').textContent=pass.type==='password'?'显示密码':'隐藏密码'};
  onForm(n?'update':'add',()=>({id:n?.id,record:Object.fromEntries(Object.keys(labels).map(k=>[k,$('#'+k).value]))}),()=>{toast('已加密保存');home()});
}
function transfer(exporting=false){
  render('transfer',heading('导入与导出','支持同时选择多个 UTF-8 CSV 文件。文件和记录数量仅受本机可用内存与磁盘空间影响。相同站点和账号会自动跳过。')+card('<div class="actions"><button id="in">导入 CSV</button><button id="out">导出 CSV</button></div>'+(exporting?form('<p class="warn">导出包含全部明文密码。仅用于迁移，请勿用电子表格打开，以免运行公式。完成后请及时删除文件。</p><label class="actions"><input type="checkbox" required>我知道下载的文件没有加密</label>'+continueButton('下载全部密码')):form('<label>选择一个或多个 UTF-8 文件<input type="file" id="files" accept=".csv,text/csv" multiple required></label><p class="note">支持多文件一次导入。重复站点与账号会自动跳过，文件中无法识别的记录会列出提示，其余有效记录照常导入。请在导入完成后删除源文件。</p>'+continueButton('导入所选文件')))));
  $('#in').disabled=!exporting;$('#out').disabled=exporting;$('#in').onclick=()=>transfer();$('#out').onclick=()=>transfer(true);
  if(exporting){onForm('export',()=>({}),a=>{const link=document.createElement('a');link.href=URL.createObjectURL(new Blob([a.csv],{type:'text/csv;charset=utf-8'}));link.download='passwords.csv';link.click();setTimeout(()=>URL.revokeObjectURL(link.href),1000);toast('已下载 '+a.count+' 条明文记录');home()})}
  else onForm('import',()=>{const files=Array.from($('#files').files);if(!files.length)throw new Error('请选择至少一个 CSV 文件');return {files}},showImportResult);
}
function showImportResult(a){
  const issues=a.issues||[];const invalid=a.skipped-a.duplicates;
  const summary='已处理 '+a.files+' 个文件，新增 '+a.added+' 条，重复账号 '+a.duplicates+' 条，跳过无效记录 '+invalid+' 条。';
  render('transfer',heading('导入完成','检查新增与跳过数量，并可查看无效记录原因。')+card('<div id="importSummary"></div><details id="importIssues"><summary>查看跳过原因</summary><ul id="issueList"></ul></details><button class="primary full" id="showVault">查看密码库</button>'));
  $('#importSummary').textContent=summary;
  const details=$('#importIssues');details.hidden=issues.length===0;
  for(const issue of issues){const li=document.createElement('li');li.textContent=issue;$('#issueList').append(li)}
  if(invalid>issues.length&&issues.length) {const li=document.createElement('li');li.textContent='其余 '+(invalid-issues.length)+' 条原因未展开';$('#issueList').append(li)}
  $('#showVault').onclick=home;
}
async function assistant(){
  clearInterval(requestPoll);requestPoll=0;
  render('assistant',heading('助手请求','助手会在这里说明要访问哪个账号和用途。选择允许、拒绝，或向助手追问。登录会话内无需再次输入验证码。')+card('<div class="row"><h2>待处理请求</h2><button id="refreshRequests">刷新</button></div><div id="requests"><p>正在读取请求…</p></div>'));
  const view=epoch;$('#refreshRequests').onclick=loadRequests;await loadRequests();if(view!==epoch||!$('#requests'))return;requestPoll=setInterval(()=>{if($('#requests'))loadRequests()},4000);
}
async function loadRequests(){
  const box=$('#requests');if(!box)return;
  try{
    const a=await api('requests');
    if(!box.isConnected||box!==$('#requests'))return;
    const drafts=new Map();
    for(const article of box.querySelectorAll('.request-card')){
      const input=article.querySelector('textarea');
      drafts.set(article.dataset.requestId,{response:input?.value||'',askOpen:!!input&&!article.querySelector('form').hidden});
    }
    const focused=box.contains(document.activeElement)?document.activeElement:null;
    const focusID=focused?.closest('.request-card')?.dataset.requestId;
    const focusSelection=focused&&'selectionStart'in focused?[focused.selectionStart,focused.selectionEnd]:null;
    box.replaceChildren();
    if(!a.items.length){const p=document.createElement('p');p.textContent='目前没有待处理请求。';box.append(p);return}
    for(const item of a.items){
      const article=document.createElement('article');article.className='request-card';article.dataset.requestId=item.id;
      const title=document.createElement('h3');title.textContent=item.summary;article.append(title);
      const purpose=document.createElement('p');purpose.textContent='用途：'+item.purpose;article.append(purpose);
      if(item.stale){const warning=document.createElement('p');warning.className='error';warning.textContent='请求所指的账号记录已变化或删除，请拒绝并让助手重新申请。';article.append(warning)}
      const account=item.account||{};
      for(const [label,key] of [['服务名','name'],['网址','url'],['账号','username']])if(account[key]){const p=document.createElement('p');p.textContent=label+'：'+account[key];article.append(p)}
      if(account.hasPassword){const p=document.createElement('p');p.textContent='助手提交了密码内容，允许后会写入密码库。';article.append(p)}
      if(Array.isArray(item.accounts)&&item.accounts.length){const details=document.createElement('details');const summary=document.createElement('summary');summary.textContent='查看全部 '+item.accounts.length+' 个请求账号';details.append(summary);const list=document.createElement('ul');list.className='requested-accounts';for(const entry of item.accounts){const li=document.createElement('li');li.textContent=entry.username?entry.name+' · '+entry.username:entry.name;list.append(li)}details.append(list);article.append(details)}
      const timer=document.createElement('small');timer.textContent='剩余 '+item.remaining+' 秒';article.append(timer);
      const controls=document.createElement('div');controls.className='actions';
      const allow=document.createElement('button');allow.className='primary';allow.textContent='允许';allow.disabled=!!item.stale;allow.onclick=async()=>{allow.disabled=true;try{await api('allow',{id:item.id});toast('已允许，助手可在短时间内领取');loadRequests()}catch(e){toast(e.message);loadRequests()}};
      const deny=document.createElement('button');deny.className='danger';deny.textContent='不允许';deny.onclick=async()=>{deny.disabled=true;try{await api('deny',{id:item.id});toast('已拒绝请求');loadRequests()}catch(e){toast(e.message);loadRequests()}};
      const ask=document.createElement('button');ask.textContent='询问';ask.onclick=()=>{formAsk.hidden=!formAsk.hidden};controls.append(allow,deny,ask);article.append(controls);
      const formAsk=document.createElement('form');const draft=drafts.get(item.id);formAsk.hidden=!draft?.askOpen;formAsk.innerHTML='<label>发送给助手的追问<textarea required maxlength="2000" placeholder="例如：这个用途还不够清楚，请说明为什么需要这些记录。"></textarea></label><button type="submit">发送追问</button>';if(draft)formAsk.querySelector('textarea').value=draft.response;formAsk.onsubmit=async e=>{e.preventDefault();try{await api('ask',{id:item.id,response:formAsk.querySelector('textarea').value});toast('追问已交给助手');loadRequests()}catch(err){toast(err.message)}};article.append(formAsk);box.append(article);
    }
    if(focusID){const target=box.querySelector('[data-request-id="'+focusID+'"] textarea');if(target){target.focus({preventScroll:true});if(focusSelection)target.setSelectionRange(...focusSelection)}}
  }catch(e){if(box.isConnected){box.replaceChildren();const p=document.createElement('p');p.className='error';p.textContent=e.message;box.append(p)}}
}
function security(){
  render('shield',heading('安全设置','验证器用于登录。活跃会话最多可连续使用 8 小时。')+card('<h2>更换或找回验证器</h2><p>请准备上次绑定时的离线恢复码。重绑不会删除记录。如果验证器和恢复码都丢失，网页无法恢复访问。</p><button id="recover">使用恢复码重绑</button>')+card('<h2>会话保护</h2><p>15 分钟没有操作会自动退出。点击顶部「锁定」立即结束登录会话。连续输错 5 次会锁定登录 5 分钟。</p>'));
  $('#recover').onclick=()=>setup(true);
}
for(const [id,label,action] of tabs){const el=document.createElement('button');el.dataset.tab=id;el.innerHTML=icon(id)+label;el.onclick=action;$('nav').append(el)}
$('#clear').onclick=async()=>{try{await api('logout')}catch{}state&&(state.authenticated=false);hideSensitive();toast('已退出登录')};
document.addEventListener('visibilitychange',()=>{if(document.hidden&&state&&(sensitive||names.length||$('#proof')||$('#code')||$('form')?.dataset.busy==='1'))hideSensitive();else if(!document.hidden)refresh().catch(()=>toast('无法连接本机服务'))});
for(const eventName of ['pointerdown','keydown','input'])document.addEventListener(eventName,()=>{if(state?.authenticated){lastActivity=Date.now();if(!document.hidden)touchSession()}},{capture:true});
window.addEventListener('pagehide',()=>{names=[];panel.replaceChildren()});
window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()});
window.addEventListener('keydown',e=>{if(e.key==='Escape'&&state?.authenticated)hideSensitive()});
setInterval(tick,500);
refresh().catch(()=>{if(!state)panel.textContent='未能连接本机密码库，请检查服务并刷新页面。'});
