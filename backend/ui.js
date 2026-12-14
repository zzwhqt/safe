'use strict';
const $=s=>document.querySelector(s), modal=$('dialog'), group='project-group-requests', personal='cloud-permission-requests';
let me, directory=[], tab='', rows=[], groups=[], epoch=0;
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const pretty=v=>'<pre>'+esc(JSON.stringify(v,null,2))+'</pre>';
const member=id=>esc(directory.find(x=>x.id===id)?.name||id);
const time=s=>new Date(s).toLocaleString('zh-CN',{timeZone:'Asia/Shanghai',hour12:false});
const label={pending:'待审批',approved:'已批准 · 未执行',rejected:'已驳回',create:'创建账号',change:'权限变更',close:'注销账号',roster:'成员变更',group:'项目立项',personal:'个人申请'};
const button=(text,id)=>'<button type="button" data-act="'+id+'">'+text+'</button>';
const tag=r=>'<span class="tag '+r.state+'">'+label[r.state]+'</span>';
const chips=(values,checked=[])=>'<div class="checks">'+values.map(([v,t])=>'<label><input type="checkbox" value="'+esc(v)+'" '+(checked.includes(v)?'checked':'')+'>'+esc(t)+'</label>').join('')+'</div>';
const selected=el=>Array.from(el.querySelectorAll('input:checked'),x=>x.value);
function signedOut(){
 me=null;directory=[];groups=[];rows=[];epoch++;
 modal.close();$('#body').replaceChildren();$('#view').replaceChildren();$('#work').hidden=$('#exit').hidden=true;
 $('#login').hidden=false;$('#who').textContent='';$('#login form').reset();
}
async function api(path,method='GET',body){
 const headers={'X-Safe-Read':'1'};
 if(method!=='GET'){
  headers['Content-Type']='application/json';headers['Idempotency-Key']=crypto.randomUUID();
  if(me)headers['X-CSRF-Token']=me.csrf;
 }
 const res=await fetch('/api/'+path,{method,headers,body:body?JSON.stringify(body):undefined,cache:'no-store'});
 if(res.status===204)return;
 const result=await res.json();
 if(!res.ok){
  if(res.status===401&&result.code==='LOGIN')signedOut();
  throw Error(result.message||'服务暂不可用');
 }
 return result;
}
async function guarded(fn,b){
 if(b?.disabled)return;
 if(b)b.disabled=true;
 $('#error').textContent=$('#message').textContent='';
 try{await fn()}catch(e){$(modal.open?'#error':'#message').textContent=e.message}
 finally{if(b)b.disabled=false}
}
function show(title,html){
 $('#title').textContent=title;$('#body').innerHTML=html;$('#error').textContent='';
 if(!modal.open)modal.showModal();
 modal.scrollTop=0;
}
$('#close').onclick=()=>modal.close();
modal.onclose=()=>{if(!modal.open)$('#body').replaceChildren()};
$('#exit').onclick=()=>guarded(async()=>{await api('session','DELETE');signedOut()});
$('#login form').onsubmit=e=>{
 e.preventDefault();const form=e.currentTarget;
 guarded(async()=>{const credentials=Object.fromEntries(new FormData(form));form.reset();
 await api('local/login','POST',credentials);await start()},e.submitter);
};
async function start(){
 me=await api('session');$('#login').hidden=true;$('#work').hidden=$('#exit').hidden=false;
 $('#who').textContent=me.name+' · '+me.memberId;
 const ceo=me.roles.includes('ceo'),cto=me.roles.includes('cto');
 if(!ceo)directory=(await api('members')).items;
 const tabs=ceo?[]:[[cto?'权限审批':'我的申请','requests'],['权限项目','groups']];
 tabs.push(['交付项目','projects']);if(cto)tabs.push(['阿里云只读','ram']);
 $('nav').innerHTML=tabs.map(([t,id])=>button(t,id)).join('');
 await render(tabs[0][1]);
}
async function all(family){
 let data=[],cursor='';
 do{
  const result=await api(family+'?limit=100'+(cursor?'&cursor='+cursor:''));
  data=data.concat(result.items);cursor=result.nextCursor;
 }while(cursor);
 return data;
}
function title(r){return r.group?.name||label[r.personal?.operation]||groups.find(g=>g.id===r.targetId)?.name||label[r.kind]}
async function render(next=tab){
 const run=++epoch;tab=next;
 const dev=me.roles.includes('developer'),v=$('#view');
 document.querySelectorAll('nav button').forEach(b=>b.className=b.dataset.act===tab?'on':'');
 v.innerHTML='<p>正在读取…</p>';
 let actions=button('刷新',tab),content='',heading='';
 if(tab==='ram'){
  heading='本机 RAM 身份';content='<p>仅手动查询本机钥匙串对应的 RAM 用户、所属组和已绑定策略。不会关联测试员工。</p>'+button('查询当前身份','read');
 }else if(tab==='projects'){
  const ps=(await api('projects')).items;if(run!==epoch)return;
  heading='交付项目 · 已建档';if(!me.roles.includes('ceo'))actions+=button('新建交付项目','new-project');
  content=ps.map(p=>'<div class="row"><div>'+esc(p.spec.name)+'<small>'+esc(p.spec.customer)+' · '+member(p.ownerId)+' · 截止 '+time(p.spec.deadline)+'</small></div><span>'+p.spec.targetBytes/1e9+' GB</span></div>').join('');
 }else{
  const [gs,a,b]=await Promise.all([api('permission-groups'),all(personal),all(group)]);
  if(run!==epoch)return;
  groups=gs.items;rows=[...a,...b].sort((x,y)=>Number(y.state==='pending')-Number(x.state==='pending'));
  if(tab==='groups'){
   heading='权限项目 · 本地方案';if(dev)actions+=button('申请立项','new-group');
   content=groups.map((g,i)=>'<button class="row" data-act="group:'+i+'"><span>'+esc(g.name)+'<small>负责人 '+member(g.leaderId)+' · '+g.identityIds.length+' 人</small></span><span>版本 '+g.version+' ›</span></button>').join('');
  }else{
   heading=(dev?'我的申请':'权限审批')+' · '+rows.filter(x=>x.state==='pending').length+' 待审';
   if(dev)actions+=button('申请个人权限','new-personal')+button('申请立项','new-group');
   content=rows.map((r,i)=>'<button class="row" data-act="row:'+i+'"><span>'+esc(title(r))+'<small>'+member(r.applicantId)+' · '+label[r.kind]+' · 版本 '+r.version+'</small></span>'+tag(r)+'</button>').join('');
  }
 }
 v.innerHTML='<section class="panel"><div class="line"><h1>'+heading+'</h1><div class="actions">'+actions+'</div></div>'+(content||'<p>暂无记录</p>')+'</section>';
}
const ops=[['oss:ListObjects','列举'],['oss:GetObject','下载'],['oss:PutObject','上传'],['oss:DeleteObject','删除']];
function rule(r){
 const [bucket,path]=r?r.resources[0].slice('acs:oss:*:*:'.length).split(/\/(.*)/s):['',''];
 const prefix=(r?.prefixes?.[0]||path||'').replace(/\*$/,'');
 return '<div class="rule"><div class="line"><strong>OSS 范围</strong>'+button('移除此条','remove')+'</div><select aria-label="授权效果"><option value="Allow">允许</option><option value="Deny" '+(r?.effect==='Deny'?'selected':'')+'>拒绝</option></select>'+
 '<input aria-label="桶名" placeholder="Bucket 名称" required value="'+esc(bucket)+'"><input aria-label="目录" placeholder="目录，如 raw/，整桶请填 *" required value="'+esc(prefix||(r?'*':''))+'">'+chips(ops,r?.actions)+ '</div>';
}
function rulesForm(rules=[]){
 if(rules.some(r=>r&&(r.resources.length!==1||(r.prefixes||[]).length>1)))throw Error('多资源规则只能查看，避免编辑时丢失范围');
 return '<div id="rules">'+rules.map(rule).join('')+'</div>'+button('＋ 添加 OSS 规则','add');
}
function readRules(){
 const result=[];
 for(const row of document.querySelectorAll('#rules .rule')){
  const [bucket,prefix]=[...row.querySelectorAll('input:not([type])')].map(x=>x.value.trim());
  const actions=selected(row),effect=row.querySelector('select').value;
  if(!actions.length||!prefix||!bucket)throw Error('请填写桶、目录并选择操作');
  const arn='acs:oss:*:*:'+bucket,path=prefix==='*'?'*':prefix.replace(/\/+$/,'')+'/*';
  if(actions.includes('oss:ListObjects'))result.push({effect,actions:['oss:ListObjects'],resources:[arn],...(path==='*'?{}:{prefixes:[path]})});
  const objects=actions.filter(x=>x!=='oss:ListObjects');
  if(objects.length)result.push({effect,actions:objects,resources:[arn+'/'+path]});
 }
 return result;
}
function people(ids){
 return '<fieldset><legend>项目成员</legend>'+chips(directory.filter(m=>m.id!==me.memberId).map(m=>[m.id,m.name]),ids)+'</fieldset>';
}
const note='<label>说明<textarea name="note" required rows="2" maxlength="1000"></textarea></label>';
function form(title,html,submit,handler){
 show(title,'<form>'+html+'<button class="primary">'+submit+'</button></form>');
 $('#body form').onsubmit=e=>{
  e.preventDefault();
  guarded(async()=>{await handler(Object.fromEntries(new FormData(e.currentTarget)));modal.close();await render()},e.submitter);
 };
}
function rosterForm(g){
 const eligible=directory.filter(m=>m.id!==g.leaderId);
 const picker=(add)=>{
  const entries=eligible.filter(m=>g.identityIds.includes(m.id)!==add);
  return '<fieldset><legend>'+(add?'添加成员':'移除成员')+'</legend>'+
   (entries.length?chips(entries.map(m=>[m.id,m.name])):'<small>暂无可选成员</small>')+'</fieldset>';
 };
 form('管理成员 · '+g.name,picker(true)+picker(false)+'<p class="banner">只记录名单变更，不同步阿里云。</p>'+note,
  '提交给 CTO', d=>{
   const [add,remove]=Array.from($('#body').querySelectorAll('fieldset'),selected);
   if(!add.length&&!remove.length)throw Error('请选择要添加或移除的成员');
   return api('permission-groups/'+g.id+'/membership-requests','POST',{version:g.version,reason:d.note,add,remove});
  });
}
function newRequest(kind,g){
 const base=g?'permission-groups/'+g.id+'/':'';
 const isPersonal=kind==='personal';
 const input=isPersonal?'<label>申请类型<select name="operation"><option value="change">变更权限</option><option value="create">创建账号</option><option value="close">注销账号</option></select></label>':
 g?'<p>'+esc(g.name)+'</p>':'<label>项目名称<input name="name" required></label>';
 form(label[kind],input+note+(!isPersonal&&kind!=='change'?people(g?.identityIds):'')+
 rulesForm(isPersonal?[]:g?.shared[0].rules||[null]),
 '提交给 CTO',async d=>{
  const ids=$('fieldset')?[me.memberId,...selected($('fieldset'))]:[];
  const rules=readRules();
  if(isPersonal)return api(personal,'POST',{operation:d.operation,description:d.note,rules});
  if(g)return api(base+'policy-requests','POST',{version:g.version,reason:d.note,rules});
  return api(group,'POST',{name:d.name,purpose:d.note,identityIds:ids,rules});
 });
}
function newProject(){
 form('新建交付项目','<label>项目名<input name="name" required></label><label>客户<input name="customer" required></label>'+people([])+
 '<label>目标 GB<input type="number" name="gb" min="0.000000001" step="any" required></label><label>时长（小时）<input name="hours" type="number" min="0.001" step="any" required></label><label>截止时间（北京时间）<input type="datetime-local" name="due" required></label>',
 '保存项目',d=>api('projects','POST',{name:d.name,customer:d.customer,memberIds:selected($('fieldset')),targetBytes:Math.round(Number(d.gb)*1e9),
 targetSeconds:Math.round(Number(d.hours)*3600),deadline:new Date(d.due+':00+08:00').toISOString()}));
}
function groupView(g){
 const dev=me.roles.includes('developer');
 show(g.name,'<h2>本地成员</h2><p>'+g.identityIds.map(member).join('、')+'</p><h2>拟议共享权限</h2>'+pretty(g.shared[0].rules)+
 '<div class="actions">'+(dev?button('申请变更权限','policy:'+g.id):'')+(g.leaderId===me.memberId?button('管理成员','roster:'+g.id):'')+'</div>');
}

function endpoint(r){return (r.personal?personal:group)+'/'+r.id}
async function detail(r){
 const trace=await api('audit-events?objectType=request&objectId='+r.id);
 const original=r[r.kind],can=me.roles.includes('cto')&&r.state==='pending';
 const names={submit:'提交申请',draft:'修改审批稿',evaluate:'核对范围',approve:'批准',reject:'驳回'};
 show(title(r),tag(r)+'<p>申请人 '+member(r.applicantId)+' · 版本 '+r.version+'</p>'+
 '<p>'+esc(original.reason||original.description||original.purpose)+'</p>'+
 (r.roster?'<p>添加　'+r.roster.add.map(member).join('、')+'<br>移除　'+r.roster.remove.map(member).join('、')+'</p>':'')+
 (r.group?'<p>成员　'+r.group.identityIds.map(member).join('、')+'</p>':'')+
 (r.targetId?'<details><summary>关联项目当前共享规则</summary>'+pretty(groups.find(g=>g.id===r.targetId)?.shared[0].rules||[])+'</details>':'')+
 '<details><summary>申请原稿</summary>'+pretty(original)+'</details>'+
 (r.roster?'':'<h2>审批范围</h2>'+pretty(r.draft?.rules||original.rules||[]))+
 (r.draft?'<p>调整说明　'+esc(r.draft.note)+'</p>':'')+
 (r.reviewerId?'<p>审批人　'+esc(r.reviewerId)+' · '+time(r.decidedAt)+'<br>'+esc(r.note)+'</p>':'')+
 '<details><summary>操作时间线 · '+trace.items.length+'</summary>'+trace.items.map(e=>'<p>'+time(e.at)+'　'+esc(names[e.action])+' · '+esc(e.actorName)+'</p>').join('')+'</details>'+
 (can?'<div class="actions">'+(r.roster?'':button('编辑审批稿','draft:'+r.id))+button('检查风险','evaluate:'+r.id)+'</div>':'')+
 (r.assessment?'<p class="banner">'+esc(r.assessment.risks.join('；')||'未触发内置规则，仍需人工核对')+'</p>':'')+
 (can?'<form>'+note+'<label>复验 CTO 本机密码<input type="password" name="proof" required autocomplete="current-password"></label><div class="actions">'+
 (r.assessment?'<button value="approve" class="primary">批准 · 不下发</button>':'')+'<button value="reject" class="reject">驳回</button></div></form>':''));
 if(can)$('#body form').onsubmit=e=>{
  e.preventDefault();
  const f=e.currentTarget;
  guarded(async()=>{
   const decision=e.submitter.value,path=endpoint(r)+(r.personal?'/review':'/decision');
   const data={decision,note:f.elements.note.value,snapshot:r.snapshot,version:r.version};
   const plain=JSON.stringify(['POST','/api/'+path,r.version,data]);
   const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(plain));
   const digest=Array.from(new Uint8Array(bytes),n=>n.toString(16).padStart(2,'0')).join('');
   const proof=f.elements.proof.value;f.elements.proof.value='';
   const {ticket}=await api('step-ups','POST',{proof,digest,action:decision,target:r.id,version:r.version});
   await api(path,'POST',{...data,ticket});modal.close();await render();
  },e.submitter);
 };
}
document.addEventListener('click',e=>{
 const b=e.target.closest('[data-act]');if(!b)return;
 const [action,id]=b.dataset.act.split(':');
 const r=rows.find(x=>x.id===id),g=groups.find(x=>x.id===id);
 guarded(async()=>{
  if(b.closest('nav')||action===tab)return render(action);
  if(action==='new-project')return newProject();
  if(action==='new-personal')return newRequest('personal');
  if(action==='new-group')return newRequest('group');
  if(action==='add')return $('#rules').insertAdjacentHTML('beforeend',rule());
  if(action==='remove')return b.closest('.rule').remove();
  if(action==='group')return groupView(groups[Number(id)]);
  if(action==='roster')return rosterForm(g);
  if(action==='policy')return newRequest('change',g);
  if(action==='row')return detail(rows[Number(id)]);
  if(action==='draft')return form('编辑审批稿',rulesForm(r.draft?.rules||r[r.kind].rules||[])+note,'保存并重新核对',
    d=>api(endpoint(r)+'/draft','PUT',{version:r.version,rules:readRules(),note:d.note}));
  if(action==='evaluate'){
   r.assessment=await api(endpoint(r)+'/evaluate','POST',{version:r.version});
   return detail(r);
  }
  if(action==='read'){
   b.textContent='查询中…';
   try{
    const data=await api('my-ram');
    show('阿里云 RAM · '+data.user,'<p>真实只读 · '+time(data.time)+'</p><p>用户组 '+esc(data.groups.join('、'))+'</p>'+
     '<p>'+esc(data.warnings.join('；'))+'</p>'+data.policies.map(p=>'<details><summary>'+esc(p.name)+'</summary><p>'+esc(p.description)+'</p>'+pretty(p.sources)+pretty(p.document??'未核实')+'</details>').join(''));
   }finally{b.textContent='查询当前身份'}
  }
 },b);
});
start().catch(e=>{signedOut();if(e.message!=='请重新登录')$('#message').textContent=e.message});
