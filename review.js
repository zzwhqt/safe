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
  state.role=data.role;state.projectRoles=data.projectRoles||[];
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
   state.tickets=data.tickets||[];state.cloudState=data.cloudState;state.connected=data.connected;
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
  }
  hydrate(data);
 }
 function hydrate(data){
  memberProjects.length=0;projects.length=0;deliveryTraffic.clear();
  const prefs=data.prefs||{};
  state.rules=prefs.rules||[];
  for(const [k,v] of Object.entries(prefs.investigations||{}))Object.assign(investigations[k],v);
  readDashboardNotices.clear();deletedDashboardNotices.clear();
  for(const id of prefs.read||[])readDashboardNotices.add(id);
  for(const id of prefs.deleted||[])deletedDashboardNotices.add(id);
  for(const p of data.projects){
   if(p.deletedAt)continue;
   const s=p.spec,name=nameOf(p.ownerId),created=Date.parse(p.createdAt);
   const project={id:p.id,kind:'delivery',name:s.name,owner:name,ownerAccount:aliases[p.ownerId],
    projectMemberAccounts:s.memberIds.map(id=>aliases[id]),customer:s.customer,deadline:timelineTimeFormat.format(Date.parse(s.deadline)).replace(' ','T').slice(0,16),
    deliveryHours:s.targetSeconds/3600,planBytes:s.targetBytes,createdOn:beijingDate(created),batches:[],stored:true,completion:p.completion,
    creation:makeTimelineEvent('创建项目',name,'项目计划 '+formatGb(s.targetBytes)+' · 项目成员 '+(s.memberIds.map(nameOf).join('、')||'无'),{subject:s.name,at:created,source:'服务器时间'})};
   memberProjects.push(project);
   for(const b of p.deliveries||[]){
    Object.assign(b,{name:s.name,owner:name,customer:s.customer});
    b.manifest=makeManifest(b,b.revision);
    if(b.authorization){
     Object.assign(b.authorization,{manifestId:b.manifest.id,source:b.readSource,target:b.target,scopes:deliveryWriteScopes(b.target),readScopes:deliveryReadScopes(b.readSource)});
     recordApprovalEvidence(b);recordBatchTraffic(b,Math.round(b.gb*1e9));
    }
    projects.push(b);project.batches.push(b.batch);
   }
  }
 }
 async function flow(op,record={},form=dialog.querySelector('form')){
  if(busy){notify('正在保存，请稍后再试');return}
  let b=projects[state.project];
  if(op==='completion'&&record.kind==='project')op='complete-project';
  let project=op==='delete-project'?record.projectId:op==='complete-project'?record.id:op==='new-delivery'?record.project:b?.projectId;
  const {password,exceptionPassword,...fields}=record;
  const data={...fields,op,project,batch:op==='new-delivery'?undefined:b?.batch,manifest:record.sourceVersion||record.manifest};
  const proof=password||exceptionPassword;
  const liveRole=ramTest&&(op==='delivery-approval'||roleBy(b?.roleId)?.arn&&
    (op==='ak-extension-review'&&record.decision==='approve'||['stop-delivery','completion'].includes(op)));
  if(liveRole&&!confirm('本次操作会同步创建、更新或撤销阿里云测试账号中的交付角色。确认继续？'))return;
  if(form)for(const field of form.querySelectorAll('[type=password]'))field.value='';
  busy=true;
  const source=dialogView;
  try{
   const response=await api('/api/workspace/commands',{method:'POST',headers:{'Content-Type':'application/json',
    ...(liveRole?{'X-Confirm-Cloud':'test-ram'}:{}),'X-CSRF-TOKEN':csrf,'Idempotency-Key':crypto.randomUUID()},body:JSON.stringify({version,action:'flow',data,proof})});
   if(op==='notices'){version=response.version;return}
   apply(response);
   if(dialogView===source)closeDialog();
   render();
   if(op==='new-delivery'){
    workFilterState.delivery={status:'approval',query:''};setDemoRoute('delivery');
    const index=projects.findLastIndex(x=>x.projectId===project);
    if(index>=0)openDeliveryDetail(index);
   }else if(op==='assign')showInvestigation(record.period);
   else if(!['rule','investigation','complete-project','delete-project'].includes(op)){
    const idx=projects.findIndex(x=>x.batch===data.batch);
    if(idx>=0)openDeliveryDetail(idx);
   }
   notify('已保存到服务器');
  }catch(err){
   const area=form?.querySelector('.form-result');
   if(area?.isConnected)area.textContent=err.message;
   else notify(err.message,'bad');
  }finally{busy=false}
 }
 function notices(){flow('notices',{read:[...readDashboardNotices],deleted:[...deletedDashboardNotices]},null)}
 async function reveal(form,owner,proof){
  form.elements.password.value='';
  try{
   const data=await api('/api/console-login',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-TOKEN':csrf},body:JSON.stringify({account:owner.account,proof})});
   version=data.version;
   if(!form.isConnected||owner!==dialogHistory.at(-1))return;
   returnDialog();
   displayDialogCredentials(true);
   for(const key of ['login','password'])dialog.querySelector('[data-credential-value="'+key+'"]').textContent=data[key];
   const view=dialogView;
   setTimeout(()=>{if(view===dialogView)maskDialogCredentials()},30000);
  }catch(err){form.querySelector('.form-result').textContent=err.message}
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
  label.innerHTML='复验工作台 CTO 密码<input type="password" required maxlength="128" autocomplete="current-password" data-proof>';
  form.querySelector('.form-result').before(label);
 }
 async function send(action,data,form){
  if(busy)return;
  busy=true;
  const field=form.querySelector('[data-proof]'),proof=field?.value;
  if(field)field.value='';
  const cloud=ramTest&&field&&data.approve!==false;
  if(cloud){
   if(!state.connected&&action!=='projectRole'){
    busy=false;
    form.querySelector('.form-result').textContent=state.cloudState;
    return;
   }
   const names=(data.ids||ossRequests.find(r=>r.id===data.id)?.ids||[]).map(id=>accountById(id)?.name);
   const target=accountById(data.target)?.name||data.newName||accountById(data.account||personalChanges.find(r=>r.id===data.id)?.account)?.name||names.join('、');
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
   notify(action==='projectRole'?'项目角色记录已更新，请查看状态':cloud?'测试云操作已完成，回执已记录':action==='project'?'已保存交付项目':'记录已保存 · 云端未执行');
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
  if(data.role==='ceo')state.project=0;
  if(data.role==='developer')accounts.developer.label='开发成员 · '+data.name;
  if(ramTest)document.querySelector('aside .foot').innerHTML='<a href="/demo/" target="_blank" rel="noopener">查看原版示例</a>';
  await synchronizeDemoClock();
  setDemoRoute(allowedPage(initialPage)?initialPage:accounts[data.role].home);
 }
 function sessionCards(){
  const cto=state.role==='cto', cards=[];
  for(const a of currentCards()){
   for(const g of accountGrants(a.id)){
    if(!g.cloudPolicy||!g.final?.some(rule=>rule.effect==='Allow'))continue;
    const ticket=state.tickets.find(t=>t.grant_id===g.id&&aliases[t.actor]===members.find(m=>m.name===people[audience()].name)?.account);
    if(!cto&&!ticket)continue;
    const action=ticket?(cto?'查看待领取':'领取临时凭证'):'下发临时会话';
    const info=ticket?'领取截止 '+timelineTimeFormat.format(ticket.deadline*1000):a.account+' · 有效期 15 分钟';
    const attr='data-sts="'+g.id+'" data-target="'+a.id+'" data-ticket="'+(ticket?.id||'')+'"';
    cards.push(rightsCard('STS','orange',g.name,info,attr,attr,action));
   }
  }
  return cards;
 }
 function sessionDialog(button){
  const {sts,target,ticket}=button.dataset;
  const g=ossRequests.find(r=>r.id===Number(sts)),a=accountById(target),cto=state.role==='cto';
  if(!g||!a)return;
  const action=cto?'下发临时会话':'领取临时凭证';
  openDialog(action,'<h3>'+escapeHtml(g.name)+'</h3><p>'+escapeHtml(people[a.person].name+' · '+a.name)+'</p>'+
   policySummary(g.final)+policyJSON(g.final)+'<p class="warning">仅限以上 OSS 范围。10 分钟内领取一次，领取后有效 15 分钟。已领取的凭证可能持续有效至到期。</p>'+
   (cto&&ticket?'<p>等待员工本人领取</p>':'<form class="rule" data-sts-form><label>复验工作台登录密码<input type="password" autocomplete="current-password" required maxlength="128"></label><p role="alert" class="form-result"></p><button class="primary">'+action+'</button></form>'));
  const f=dialog.querySelector('[data-sts-form]');
  if(!f)return;
  f.onsubmit=async e=>{
   e.preventDefault();e.stopPropagation();
   if(busy||!state.connected)return;
   if(cto&&!confirm('确认在测试账号创建或复用专用角色，并允许 '+a.name+' 领取以上范围的临时凭证？'))return;
   const field=f.querySelector('input'),proof=field.value;
   field.value='';busy=true;f.querySelector('button').disabled=true;
   try{
    const result=await api('/api/test-sessions'+(cto?'':'/collect'),{method:'POST',
     headers:{'Content-Type':'application/json','X-CSRF-TOKEN':csrf,'X-Confirm-Cloud':'test-ram'},
     body:JSON.stringify(cto?{grant:g.id,target,proof}:{ticket,proof})});
    if(cto){
     apply(result);if(f.isConnected)closeDialog();render();notify('已下发，请员工在 10 分钟内领取');
    }else{
     state.tickets=state.tickets.filter(t=>t.id!==ticket);
     if(f.isConnected){
      closeDialog();
      openDialog('临时凭证 · 仅展示一次','<p>失效时间（北京） '+escapeHtml(timelineTimeFormat.format(Date.parse(result.Expiration)))+'</p><p class="warning">请妥善保管，关闭后无法再查看。</p><textarea readonly rows="10" aria-label="STS 临时凭证"></textarea>');
      dialog.querySelector('textarea').value=JSON.stringify(result,null,2);
     }
     apply(await api('/api/workspace'));render();
    }
   }catch(error){
    if(f.isConnected)f.querySelector('.form-result').textContent=error.message;
    else notify(error.message,'bad');
   }finally{busy=false;f.querySelector('button').disabled=false}
  };
 }
 if(ramTest)app.addEventListener('click',e=>{
  const button=e.target.closest('[data-sts]');
  if(button)sessionDialog(button);
 });

 const roleOptions={view:'查看实例和监控',create:'创建实例',operate:'启动、停止与重启',release:'释放实例',image:'制作镜像',scale:'查看、启停及修改伸缩组'};
 const roleList=()=>state.projectRoles||[];
 const roleBy=id=>roleList().find(r=>r.id===Number(id));
 function roleMember(r){
  const a=accountById(r.target);
  return (people[a?.person]?.name||'待绑定')+' · '+(r.username||a?.name||'未绑定');
 }
 function roleRows(rows){
  return rows.map(r=>'<button class="oss-record" data-role-info="'+r.id+'"><span><strong>'+escapeHtml(r.project)+'</strong><small>'+escapeHtml(roleMember(r))+' · '+escapeHtml(r.batch||r.tag)+'</small></span>'+chip(escapeHtml(r.status),r.status==='已生效'?'good':'')+'</button>').join('');
 }
 function roleReview(){
  const rows=roleList().slice().sort((a,b)=>Number(b.status.startsWith('待'))-Number(a.status.startsWith('待')));
  return '<section class="panel section-space"><h2>项目角色</h2>'+(roleRows(rows)||'<p class="muted">暂无角色申请</p>')+'</section>';
 }
 function groupRoles(group){
  const rows=roleList().filter(r=>r.root===group.root);
  return '<section><div class="head"><h3>项目角色</h3>'+((state.role==='cto'||ownsGroup(group))?'<button class="secondary" data-role-new="'+group.id+'">创建角色</button>':'')+'</div>'+
   (roleRows(rows)||'<small>可为指定成员单独设置工作台权限。</small>')+'</section>';
 }
 function deliveryCards(){
  return roleList().filter(r=>r.batch&&accountById(r.target)?.person===audience()&&!['已撤销','已驳回'].includes(r.status))
   .map(r=>rightsCard('RAM','blue',r.project,r.batch+' · '+r.status,'data-role-info="'+r.id+'"','data-role-info="'+r.id+'"','查看角色'));
 }
 function deliveryRole(b){
  const r=roleBy(b.roleId);
  return r?'<section class="row"><h3>交付工作台角色</h3>'+roleRows([r])+'</section>':'';
 }
 function roleProof(){return '<label>复验工作台密码<input type="password" data-proof required autocomplete="current-password" maxlength="128"></label>'}
 function roleDialog(g,r){
  const cto=state.role==='cto',pending=r?.status==='待审批',edit=!r||cto&&pending;
  const tag=r?.tag||'project-'+g.root;
  const action=!r?'request':pending?'approve':['待连接','待绑定账号'].includes(r.status)?'retry':'revoke';
  const buttons=!r?'<button class="primary">'+(cto?'创建并下发':'提交给 CTO')+'</button>':!cto||['已撤销','已驳回'].includes(r.status)?'':
    pending?'<label>驳回原因<textarea name="note" maxlength="400"></textarea></label><div class="actions"><button class="primary" value="approve">批准并创建</button><button class="secondary oss-reject" value="reject">驳回</button></div>':
    '<div class="actions">'+(action==='retry'?'<button class="primary" value="retry">重新下发</button>':'')+'<button class="secondary oss-reject" value="revoke">撤销角色授权</button></div>';
  const target=r?'':'<label>指定项目成员<select name="target">'+g.ids.map(id=>'<option value="'+id+'">'+escapeHtml(roleMember({target:id}))+'</option>').join('')+'</select></label>';
  const info=r?facts([['成员账号',escapeHtml(roleMember(r))],['状态',escapeHtml(r.status)],['角色名称',escapeHtml(r.role)],['审批人',escapeHtml(r.by||'待审批')],['有效期',r.until?timelineTimeFormat.format(r.until):r.batch?'至停传或完成':'至撤销'],['申请原因',escapeHtml(r.purpose||'交付审批自动配置')]])+
    (r.note?'<p>'+escapeHtml(r.note)+'</p>':'')+
    (r.arn?'<p class="mono">'+escapeHtml(r.arn)+'</p>':''):'';
  const rights=edit?Object.entries(roleOptions).map(([key,title])=>'<label class="permission-action"><input type="checkbox" value="'+key+'" name="right" '+((r?.permissions||['view']).includes(key)?'checked':'')+'>'+title+'</label>').join(''):'<p>'+r.permissions.map(key=>roleOptions[key]).join('、')+'</p>';
  openDialog(r?'项目角色详情':'创建项目角色','<h3>'+escapeHtml(r?.project||g.name)+'</h3>'+info+
   '<p class="muted">资源标签　<code>SafeProject = '+escapeHtml(tag)+'</code></p>'+
   '<p class="muted">登录阿里云控制台后从头像菜单切换身份，按角色名称选择。创建实例时必须填写上述标签。角色不会自动标记已有资源。</p>'+
   '<form class="rule" data-form="project-role">'+target+'<h3>角色权限</h3>'+rights+
   (r?'<details class="branch"><summary>策略 JSON</summary><pre class="access-json">'+escapeHtml(JSON.stringify(r.policy,null,2))+'</pre></details>'+
    '<details class="branch"><summary>操作记录</summary>'+r.history.map(h=>'<p>'+escapeHtml(h.at+' · '+h.actor+' · '+h.action+' · '+h.status)+'</p>').join('')+'</details>':
   '<label>用途说明<textarea required maxlength="400" name="purpose"></textarea></label>'+dateTimeField('until','有效期至（可选，留空至撤销）'))+
   (buttons&&cto?roleProof():'')+'<p class="form-result" role="alert"></p>'+buttons+'</form>',{wide:true});
  const f=dialog.querySelector('form');
  if(f.elements.until)f.elements.until.required=false;
  f.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   if(!buttons)return;
   const fd=new FormData(f),operation=e.submitter?.value||action,permissions=fd.getAll('right');
   const fail=msg=>f.querySelector('.form-result').textContent=msg;
   if(operation==='reject'&&!fd.get('note')?.trim())return fail('请填写驳回原因');
   if(['approve','request'].includes(operation)&&!permissions.length)return fail('请选择角色权限');
   send('projectRole',{operation,id:r?.id,root:g?.root,target:r?.target||fd.get('target'),purpose:fd.get('purpose'),until:fd.get('until'),permissions,note:fd.get('note'),approve:operation!=='reject'},f);
  };
 }
 document.addEventListener('click',e=>{
  const b=e.target.closest('[data-role-new],[data-role-info]');
  if(!b)return;
  const g=currentProjects().find(x=>x.id===Number(b.dataset.roleNew)),r=roleBy(b.dataset.roleInfo);
  if(g||r)roleDialog(g,r);
 });
 function approvalRole(b){
  return '<section class="rule"><h3>自动创建交付角色</h3><p>'+escapeHtml(b.sender)+' · SafeProject = delivery-'+escapeHtml(b.batch.toLowerCase())+'</p><p>'+Object.values(roleOptions).join('、')+'</p><small>测试环境将实际配置 RAM 角色。没有绑定账号或未连接时保留为待下发。交付 AK 和传输仍为模拟。</small></section>'+
   (ramTest?'<label>复验 CEO 工作台密码<input name="password" type="password" required autocomplete="current-password"></label>':'');
 }

 return {groupRoles,roleReview,deliveryRole,deliveryCards,approvalRole,flow,reveal,notices,start,send,addProof,aliases,sessionCards};
})();
reviewBridge.start().catch(()=>{app.textContent='加载失败，请刷新或重新登录。'});
