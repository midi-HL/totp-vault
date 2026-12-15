'use strict';
const $ = s => document.querySelector(s);
const panel = $('#panel');
const tabs = [
  ['vault','密码库',home], ['plus','新增记录',()=>editor()],
  ['transfer','导入导出',transfer], ['assistant','助手请求',assistant], ['shield','安全设置',security]
];
const icon = name => '<svg class="icon" aria-hidden="true"><use href="#'+name+'"/></svg>';
const card = body => '<div class="card">'+body+'</div>';
const heading = (title,desc) => '<h1>'+title+'</h1><p>'+desc+'</p>';
const submit = label => '<button class="primary full" type="submit">'+label+icon('next')+'</button>';
const gate = label => '<div class="gate"><div class="row"><label for="code">验证器六位码</label><span class="timer" aria-live="off"></span></div><input class="otp" type="text" inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code" maxlength="6" required id="code" placeholder="000000"></div>'+submit(label);
const continueButton = label => '<span class="timer" aria-live="off" hidden></span>'+submit(label);
const form = body => '<form autocomplete="off">'+body+'</form>';
const errorBox = '<p role="alert" class="error" hidden></p>';
let state, delta=0, epoch=0, refreshID=0, deadline=0, sensitive=false, names=[], listUntil=0;
function render(tab,html,seconds=0){
  epoch++;
  sensitive=seconds>0;
  deadline=seconds?Date.now()+seconds*1000:0;
  $('#main').classList.toggle('setup',!state.bound);
  $('nav').hidden=!state.bound;
  $('#clear').hidden=!state.bound && !sensitive;
  for(const btn of $('nav').children) btn.classList.toggle('current',btn.dataset.tab===tab);
  panel.innerHTML=html+errorBox; // templates and fixed labels only. Data goes into textContent or value.
  tick();
  window.scrollTo(0,0);
}
function tick(){
  const now=Date.now();
  if(listUntil && now>=listUntil){names=[];listUntil=0;if($('#list')){home();return}}
  if(deadline && now>=deadline){
    const expiredRequest=!!$('#target');
    lock();
    if(expiredRequest)toast('请求已过期，请让助手重新申请');
    return;
  }
  const remaining=$('#remaining');
  if(remaining)remaining.textContent=Math.ceil((deadline-now)/1000);
  const f=$('form'), timer=f?.querySelector('.timer');
  if(!timer || !state)return;
  const t=Math.floor((now+delta)/1000);
  const blocked=state.time+state.locked-t;
  const hasCode=!!$('#code');
  const used=hasCode && state.used && Math.floor(t/30)<=Math.floor(state.time/30);
  const sec=30-(t%30);
  timer.hidden=!hasCode && blocked<=0;
  const text=blocked>0?'锁定 '+blocked+' 秒':used?'下个码还有 '+sec+' 秒':sec+' 秒后换码';
  if(!timer.hidden && timer.textContent!==text)timer.innerHTML=icon('clock')+text;
  f.querySelector('button[type=submit]').disabled=blocked>0||used||f.dataset.busy==='1';
}
function lock(){
  names=[];listUntil=0;
  if(state?.bound)home();else setup(false);
}
async function api(op,args={}){
  const r=await fetch('/api',{method:'POST',headers:{'Content-Type':'application/json','X-Vault':'1'},body:JSON.stringify({...args,op}),cache:'no-store',credentials:'omit',redirect:'error'});
  if(r.status===503)throw new Error('密码库繁忙，请稍后重试');
  const a=await r.json().catch(()=>{throw new Error('服务响应异常，请刷新并核对操作结果')});
  if(!r.ok)throw new Error(a.error||'操作失败，请稍后重试');
  return a;
}
async function refresh(){
  const id=++refreshID;
  const next=await api('status');
  if(id!==refreshID)return;
  const changed=!state || state.bound!==next.bound;
  state=next;
  delta=state.time*1000-Date.now();
  if(changed)lock();else tick();
}
function showError(err){
  const p=$('.error');
  p.textContent=err.message||'无法连接密码库';
  p.hidden=false;
}
function toast(text){
  $('#toast')?.remove();
  const e=document.createElement('div');e.id='toast';e.setAttribute('role','status');e.textContent=text;
  document.body.append(e);setTimeout(()=>e.remove(),3500);
}
function onForm(op,args,done){
  const f=$('form'),current=epoch;
  f.onsubmit=async event=>{
    event.preventDefault();
    if(f.dataset.busy==='1'||document.hidden)return;
    f.dataset.busy='1';$('button[type=submit]').disabled=true;
    $('.error').hidden=true;
    try{
      const values=await args();
      if(current!==epoch||document.hidden)return;
      if($('#code')){values.code=$('#code').value;$('#code').value=''}
      const a=await api(op,values);
      if(current!==epoch||document.hidden)return;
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
  const desc=recover?'输入上次绑定时保存的恢复码。验证新设备后，旧设备和旧恢复码就会失效。':'用手机上的 Google Authenticator 或其他 TOTP 验证器，为每次查看生成六位码。';
  const label=recover?'恢复码':'一次性配对码';
  render('shield',card('<div class="stamp">'+icon('shield')+'安全设置</div>'+heading(title,desc)+
    '<div class="steps"><span>01 核对身份</span><i></i>02 扫码与备份<i></i>03 验证</div>'+
    form('<label>'+label+'<input id="proof" type="password" autocomplete="off" required maxlength="64" placeholder="粘贴 32 位'+label+'"></label>'+
    (recover?'':'<p class="note">在运行服务的主机上，从密钥目录的 <code>setup.txt</code> 读取配对码。请勿分享配对码。</p>')+continueButton('继续'))));
  onForm('begin',()=>({proof:$('#proof').value}),a=>pair(a,recover));
}
function pair(a,recover){
  render('shield',card(heading('扫码并备份恢复码','在验证器中点「＋」扫码，或手动添加基于时间的密钥。请在 5 分钟内完成。')+
    '<div class="pair"><img alt="验证器配对二维码" id="qr"><div><small>手动密钥 · SHA1 / 30 秒</small><code id="secret"></code></div></div>'+
    '<div class="warn">请把以下新恢复码保存在离线安全处。仅本次显示，确认后生效。<div><code id="recovery"></code></div></div>'+
    form('<label class="actions"><input type="checkbox" required>我已单独保存新恢复码</label>'+gate(recover?'确认更换':'完成绑定'))),300);
  $('#qr').src='data:image/png;base64,'+a.qr;
  $('#secret').textContent=a.secret;$('#recovery').textContent=a.recovery;
  onForm('confirm',()=>({id:a.id}),()=>{state.bound=true;lock();toast('已绑定，请使用下一轮新码')});
}
function home(){
  if(names.length && Date.now()<listUntil){list();return}
  render('vault',heading('我的密码库','服务名、账号、密码和备注均加密保存。')+
    card('<div class="stamp">'+icon('lock')+'已锁定</div><h2>查看服务列表</h2><p>列表只显示服务名，三分钟后隐藏。查看单条记录需要新的六位码。</p>'+form(gate('验证并查看列表'))+
    '<div class="actions"><button id="new">新增记录</button><button id="import">从 Google 导入</button></div>'));
  $('#new').onclick=()=>editor();$('#import').onclick=()=>transfer();
  onForm('list',()=>({}),a=>{
    names=a.items;listUntil=Date.now()+180000;
    if(names.length){list();return}
    render('vault',heading('我的密码库','还没有记录。')+card('<div class="actions"><button id="new">新增第一条</button><button id="import">从 Google 导入</button></div>'));
    $('#new').onclick=()=>editor();$('#import').onclick=()=>transfer();
  });
}
function list(){
  render('vault',heading('我的密码库','选择一条记录，然后用新码查看。')+
    card('<input id="search" type="search" placeholder="搜索服务名" aria-label="搜索服务名" autocomplete="off"><small id="count"></small><div id="list" class="list"></div><button id="more" class="full">显示更多</button>'),
    (listUntil-Date.now())/1000);
  let limit=50;
  const draw=()=>{
    const hits=names.filter(n=>n.name.toLowerCase().includes($('#search').value.toLowerCase()));
    $('#count').textContent='找到 '+hits.length+' 条记录';
    $('#list').replaceChildren();
    for(const n of hits.slice(0,limit)){
      const btn=document.createElement('button');btn.className='item';
      btn.innerHTML='<span><bdi></bdi><small></small></span>'+icon('next');
      btn.querySelector('bdi').textContent=n.name;btn.querySelector('small').textContent=n.id;
      btn.onclick=()=>select(n);$('#list').append(btn);
    }
    $('#more').hidden=limit>=hits.length;
  };
  $('#search').oninput=()=>{limit=50;draw()};$('#more').onclick=()=>{limit+=50;draw()};draw();
}
function select(n){
  render('vault',heading('查看记录','验证成功后显示 30 秒。切换标签页会立即锁定。')+
    card('<h2 id="name"></h2><small id="recordID"></small>'+form(gate('显示账号与密码'))+
    '<div class="actions"><button id="back">返回</button><button id="delete" class="danger">删除记录</button></div>'),180);
  $('#name').textContent=n.name;$('#recordID').textContent=n.id;
  $('#back').onclick=home;$('#delete').onclick=()=>removeRecord(n);
  onForm('get',()=>({id:n.id}),a=>detail(n,a.record));
}
function removeRecord(n){
  render('vault',heading('删除记录','删除后无法撤销，请核对服务名和记录 ID。')+card(
    '<h2 id="name"></h2><small id="recordID"></small>'+form(gate('确认永久删除'))+'<button class="full" id="cancel">取消</button>'),120);
  $('#name').textContent=n.name;$('#recordID').textContent=n.id;
  $('#cancel').onclick=home;
  onForm('delete',()=>({id:n.id}),()=>{lock();toast('已删除')});
}
const labels={name:'服务名',url:'网址',username:'账号',password:'密码',note:'备注'};
function detail(n,r){
  render('vault',heading('记录详情','复制后的内容会留在系统剪贴板，请及时清理。')+
    card('<div class="timer" aria-live="off">'+icon('clock')+'<span id="remaining"></span>秒后隐藏</div><div id="fields"></div>'+
    '<div class="actions"><button id="edit">编辑</button><button id="back">隐藏并返回</button><button class="danger" id="delete">删除</button></div>'),30);
  for(const [k,label] of Object.entries(labels)){
    const el=document.createElement('div');el.className='field';
    el.innerHTML='<div class="row"><small>'+label+'</small><button class="text">复制</button></div><div class="value"></div>';
    el.querySelector('.value').textContent=r[k]||'—';
    el.querySelector('button').onclick=async()=>{try{await navigator.clipboard.writeText(r[k]);toast('已复制')}catch{toast('请手动选择并复制')}};
    $('#fields').append(el);
  }
  $('#back').onclick=home;$('#edit').onclick=()=>editor(n,r);$('#delete').onclick=()=>removeRecord(n);
}
function editor(n,r){
  render('plus',heading(n?'编辑记录':'新增记录',n?'请在两分钟内保存，切换标签页将清空编辑内容。':'服务名和密码必填。每次保存只接受一个新码。')+
    card(form('<label>服务名 *<input id="name" required maxlength="512" placeholder="例如，个人邮箱"></label><label>网址<input id="url" maxlength="4096" placeholder="https://"></label><label>账号<input id="username" maxlength="2048"></label>'+
    '<label>密码 *<input id="password" autocomplete="new-password" type="password" maxlength="4096" required></label><div class="actions"><button type="button" id="generate">随机生成 24 位</button><button type="button" id="show">显示密码</button></div>'+
    '<label>备注<textarea id="note" maxlength="16384"></textarea></label>'+gate('加密保存'))),n?120:600);
  if(r)for(const k of Object.keys(labels))$('#'+k).value=r[k];
  const pass=$('#password');
  $('#generate').onclick=()=>{
    const abc='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%*-_';
    pass.value=Array.from(crypto.getRandomValues(new Uint8Array(24)),b=>abc[b%64]).join('');
    toast('已生成，请记得复制或保存');
  };
  $('#show').onclick=()=>{pass.type=pass.type==='password'?'text':'password';$('#show').textContent=pass.type==='password'?'显示密码':'隐藏密码'};
  onForm(n?'update':'add',()=>({id:n?.id,record:Object.fromEntries(Object.keys(labels).map(k=>[k,$('#'+k).value]))}),()=>{lock();toast('已加密保存')});
}
function transfer(exporting=false){
  render('transfer',heading('导入与导出','兼容 Google 密码管理器的 CSV 文件。')+
    card('<div class="actions"><button id="in">导入 CSV</button><button id="out">导出 CSV</button></div>'+
    (exporting?form('<p class="warn">导出包含全部明文密码。仅用于迁移，请勿用电子表格打开，以免运行公式。完成后请及时删除文件。</p><label class="actions"><input type="checkbox" required>我知道下载的文件没有加密</label>'+gate('验证并下载全部密码')):
    form('<label>选择 UTF-8 文件<input type="file" id="file" accept=".csv,text/csv" required></label><p class="note">最多 5 MiB、3,000 条。五个字段完全相同的记录会跳过。请在导入完成后删除源文件。</p>'+gate('验证并导入')))));
  $('#in').disabled=!exporting;$('#out').disabled=exporting;
  $('#in').onclick=()=>transfer();$('#out').onclick=()=>transfer(true);
  if(exporting){
    onForm('export',()=>({}),a=>{
      const link=document.createElement('a');
      link.href=URL.createObjectURL(new Blob([a.csv],{type:'text/csv;charset=utf-8'}));
      link.download='passwords.csv';link.click();
      setTimeout(()=>URL.revokeObjectURL(link.href),1000);
      lock();toast('已请求下载 '+a.count+' 条明文记录');
    });
  }else{
    onForm('import',async()=>{
      const f=$('#file').files[0];
      if(f.size>5242880)throw new Error('请拆分为小于 5 MiB 的文件');
      const bytes=await f.arrayBuffer();
      try{return {csv:new TextDecoder('utf-8',{fatal:true}).decode(bytes)}}
      catch{throw new Error('文件编码无效，请选择 UTF-8 格式的 CSV 文件')}
    },a=>{lock();toast('已导入 '+a.added+' 条，跳过 '+a.skipped+' 条重复记录')});
  }
}
function assistant(){
  render('assistant',heading('助手请求','只批准你亲自发起的操作。请勿向助手发送六位码或恢复码。')+
    card(form('<label>助手提供的请求编号<input id="ref" required maxlength="12" placeholder="12 位字母和数字" autocomplete="off"></label>'+continueButton('核对请求'))));
  onForm('preview',()=>({id:$('#ref').value.trim().toUpperCase()}),(a,q)=>{
    const label={list:'发送所有服务名和记录 ID',get:'发送一条记录的全部明文',add:'添加助手提供的一条记录'}[a.action];
    render('assistant',heading('确认授权给助手',label)+card('<p class="value" id="target"></p><p class="timer" aria-live="off">'+icon('clock')+'请求将在 <span id="remaining"></span> 秒后过期</p><p class="warn">核对请求编号、操作和目标。助手可能把结果保存到对话或日志中。授权后 30 秒内可领取一次。</p>'+form(gate('仅批准这一次'))+'<button class="full" id="cancel">取消</button>'),a.remaining);
    $('#target').textContent='请求编号 '+q.id+(a.id?'\n记录 ID '+a.id:'')+(a.name?'\n新增服务名 '+a.name:'');
    $('#cancel').onclick=lock;
    onForm('approve',()=>q,()=>{lock();toast('已批准，请让助手在 30 秒内领取')});
  });
}
function security(){
  render('shield',heading('安全设置','已绑定基于时间的验证器。请开启手机的自动校时。')+
    card('<h2>更换或找回验证器</h2><p>请准备上次绑定时的离线恢复码。重绑不会删除记录。如果验证器和恢复码都丢失，网页无法恢复访问。</p><button id="recover">使用恢复码重绑</button>')+
    card('<h2>每轮验证码只能用一次</h2><p>30 秒换码。连续输错 5 次，所有入口锁定 5 分钟。离开时请立即锁定并清理剪贴板。</p>'));
  $('#recover').onclick=()=>setup(true);
}
for(const [id,label,action] of tabs){
  const el=document.createElement('button');el.dataset.tab=id;el.innerHTML=icon(id)+label;
  el.onclick=()=>action();$('nav').append(el);
}
$('#clear').onclick=lock;
document.addEventListener('visibilitychange',()=>{
  // Invalidate in-flight forms, too. A response can arrive after the code field was emptied.
  if(document.hidden && state && (sensitive||names.length||$('#proof')?.value||$('#code')?.value||$('form')?.dataset.busy==='1'))lock();
  else if(!document.hidden)refresh().catch(()=>toast('无法连接本机服务'));
});
window.addEventListener('pagehide',()=>{if(state)lock()});
window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()});
window.addEventListener('keydown',e=>{if(e.key==='Escape'&&state)lock()});
setInterval(tick,500);
refresh().catch(()=>{if(!state)panel.textContent='未能连接本机密码库，请检查服务并刷新页面。'});
