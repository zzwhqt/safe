// Java mode uses the same UI as index.html. The server is authoritative for the local ledger.
const reviewBridge=(()=>{
 let csrf,version,identity,busy=false;
 const aliases={wang:'zhao.yu',zhao:'lin.xiao',zhou:'zhou.ming',cto:'cto.chenming'};
 const initialPolicies=ramAccounts.map(a=>({id:a.id,policies:[...a.policies],grants:{...a.policyGrants}}));
 const nameOf=id=>members.find(m=>m.account===aliases[id])?.name||id;
 async function api(path,options={}){
  const response=await fetch(path,{cache:'no-store',...options});
  if(response.status===401){location.replace('/login.html');throw Error('请重新登录')}
  if(!response.ok){
   const info=await response.json().catch(()=>({}));
   throw Error(info.message||'操作未完成，请刷新并检查登录状态');
  }
  return response.status===204?null:response.json();
 }
 function apply(data){
  if(identity&&identity!==data.id){location.reload();return}
  identity=data.id;version=data.version;
  state.role=data.role;
  state.developerAccount=data.role==='developer'?data.account:'zhao.yu';
  state.person=state.role==='developer'?demoDeveloper().person:state.person;
  ossRequests.splice(0,ossRequests.length,...(data.oss||[]));
  state.grants=data.grants||[];
  personalChanges.splice(0,personalChanges.length,...(data.personal||[]));
  for(const seed of initialPolicies){
   const a=accountById(seed.id);
   a.policies=seed.policies.slice();a.policyGrants={...seed.grants};
  }
  for(const r of [...personalChanges].reverse()){
   if(!r.final)continue;
   const a=r.account===autoAccess.id?autoAccess:accountById(r.account);
   if(!a)continue;
   if(a.policyGrants)for(const key of r.final)if(!a.policies.includes(key))a.policyGrants[key]={by:r.by};
   a.policies=[...r.final];
  }
  if(ramTest){
   if(!data.sandbox)throw Error('测试环境未启用');
   state.cloudState=data.cloudState;state.connected=data.connected;
   for(const a of ramAccounts){
    const target=data.targets?.find(t=>t.id===a.id);
    a.active=!!target;a.policies=target?.policies||[];a.policyGrants={};
    a.name=target?.name||'未绑定';
   }
   for(const [i,person] of people.entries()){
    person.cloud=ownedRamAccounts({person:i})[0]?.name||'未绑定';
    person.identity=person.cloud;person.key='';
   }
   ramPolicies.splice(0,ramPolicies.length,...ramPolicies.filter(p=>['AliyunECSReadOnlyAccess','AliyunOSSReadOnlyAccess'].includes(p.name)));
   accounts.developer.pages=['access'];accounts.developer.home='access';
   accounts.cto.pages=['access','permission-review'];accounts.cto.home='access';
  }
  for(const p of data.projects){
   const s=p.spec;
   if(getProject(p.id))continue;
   const name=nameOf(p.ownerId),created=Date.parse(p.createdAt);
   memberProjects.push({id:p.id,kind:'delivery',name:s.name,owner:name,ownerAccount:aliases[p.ownerId],
    projectMemberAccounts:s.memberIds.map(id=>aliases[id]),customer:s.customer,deadline:timelineTimeFormat.format(Date.parse(s.deadline)).replace(' ','T').slice(0,16),
    deliveryHours:s.targetSeconds/3600,planBytes:s.targetBytes,createdOn:beijingDate(created),batches:[],stored:true,
    creation:makeTimelineEvent('创建项目',name,'项目计划 '+formatGb(s.targetBytes),{subject:s.name,at:created,source:'Java 服务时间'})});
  }
 }
 function addProof(form){
  if(!form||state.role!=='cto'||!['personal-edit','oss-project','member-review','account-review'].includes(form.dataset.form))return;
  const approval=form.querySelector('[value=approve]:is(button)');
  if(approval)approval.textContent=ramTest?'批准并下发':'批准并记录';
  if(ramTest){
   const note=document.createElement('p');
   note.className='warning';
   note.textContent=state.connected?'确认后将实际修改测试云账号。驳回不触发云操作。':'控制用户未就绪，仅可驳回。';
   form.querySelector('.form-result').before(note);
  }
  const label=document.createElement('label');
  label.innerHTML='复验本机 CTO 密码<input type="password" required maxlength="128" autocomplete="current-password" data-proof>';
  form.querySelector('.form-result').before(label);
 }
 async function send(action,data,form){
  if(busy)return;
  busy=true;
  const field=form.querySelector('[data-proof]'),proof=field?.value;
  if(field)field.value='';
  const cloud=ramTest&&field&&data.approve!==false;
  if(cloud){
   if(!state.connected){
    busy=false;
    form.querySelector('.form-result').textContent=state.cloudState;
    return;
   }
   const names=(data.ids||ossRequests.find(r=>r.id===data.id)?.ids||[]).map(id=>accountById(id)?.name);
   const target=data.newName||accountById(data.account||personalChanges.find(r=>r.id===data.id)?.account)?.name||names.join('、');
   if(!confirm('确认实际修改阿里云测试环境？\n目标：'+target+'\n请确认表单里的策略和成员范围。')){busy=false;return}
  }
  const buttons=[...form.querySelectorAll('button')].filter(x=>!x.disabled);
  buttons.forEach(b=>b.disabled=true);
  const source=dialogView;
  try{
   const result=await api('/api/workspace/commands',{method:'POST',headers:{'Content-Type':'application/json',
    ...(cloud?{'X-Confirm-Cloud':'test-ram'}:{}),'X-CSRF-TOKEN':csrf,'Idempotency-Key':crypto.randomUUID()},body:JSON.stringify({version,action,data,proof})});
   const unchanged=source===dialogView;
   apply(result);
   if(unchanged)closeDialog();
   if(action==='project'){
    workFilterState.projects={status:'pending',query:''};setDemoRoute('projects');
    const saved=data.name&&memberProjects.find(x=>x.stored&&x.name===data.name);
    if(saved&&unchanged)openProjectDetail(saved.id);
   }else render();
   notify(cloud?'测试云操作已完成，回执已记录':action==='project'?'已保存交付项目':'记录已保存 · 云端未执行');
  }catch(err){
   const area=form.querySelector('.form-result');
   if(area&&form.isConnected)area.textContent=err.message;
   else notify(err.message,'bad');
  }finally{busy=false;buttons.forEach(b=>b.disabled=false)}
 }
 async function start(){
  const [token,data]=await Promise.all([api('/api/csrf'),api('/api/workspace')]);
  csrf=token.token;apply(data);
  const control=document.querySelector('.account-control');
  control.innerHTML='<span class="chip">'+escapeHtml(data.name)+'</span><button class="secondary" id="reload-ledger">刷新</button><button class="secondary" id="signout">退出</button>';
  control.hidden=false;
  control.querySelector('#reload-ledger').onclick=()=>location.reload();
  control.querySelector('#signout').onclick=async()=>{
    await api('/api/logout',{method:'POST',headers:{'X-CSRF-TOKEN':csrf}});location.replace('/login.html');
  };
  document.querySelector('aside .foot').innerHTML=ramTest?'<small>RAM 测试环境 · 独立台账</small>':'<small>Java 本机版 · 云端只读</small>';
  if(data.role==='ceo')state.project=1;
  if(data.role==='developer')accounts.developer.label='开发成员 · '+data.name;
  await synchronizeDemoClock();
  setDemoRoute(allowedPage(initialPage)?initialPage:accounts[data.role].home);
 }
 return {start,send,addProof,aliases};
})();
reviewBridge.start().catch(()=>{app.textContent='加载失败，请刷新或重新登录。'});
