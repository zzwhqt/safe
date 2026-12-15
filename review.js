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
  state.programKeys=data.programKeys||[];
  state.programMode=!!data.programMode;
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
   const target=action==='program'?state.programKeys.find(k=>k.id===data.id)?.name:accountById(data.target)?.name||data.newName||accountById(data.account||personalChanges.find(r=>r.id===data.id)?.account)?.name||names.join('、');
   const list=data.document?'\n将以此 JSON 替换本次管理的授权：\n'+JSON.stringify(data.document,null,2):Array.isArray(data.policies)?'\n策略：'+(data.policies.join('、')||'无'):'';
   if(!confirm('确认实际修改阿里云测试环境？\n目标：'+target+list+'\n请确认表单里的策略和成员范围。')){busy=false;return}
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
 function changePassword(login){
  openDialog('修改密码','<form id="password-change" class="rule">'+
   '<p>工作台账号　<strong>'+escapeHtml(login)+'</strong></p>'+
   '<input hidden name="username" autocomplete="username" value="'+escapeHtml(login)+'">'+
   '<label>当前密码<input type="password" name="currentPassword" required autocomplete="current-password" maxlength="128"></label>'+
   '<label>新密码<input type="password" name="newPassword" required autocomplete="new-password" minlength="15" maxlength="128"></label>'+
   '<small>15–128 个字符，首尾不能有空白。建议使用一组容易记住的长词句。</small>'+
   '<label>确认新密码<input type="password" name="confirmation" required autocomplete="new-password" maxlength="128"></label>'+
   '<p class="muted">保存后所有设备都需重新登录。审批和查看密钥时请用新密码。不会更改阿里云 RAM 密码或 AK。</p>'+
   '<p role="alert" class="form-result"></p><button class="primary">保存并重新登录</button></form>');
  const f=dialog.querySelector('#password-change'),message=f.querySelector('[role=alert]'),button=f.querySelector('button');
  f.onsubmit=async e=>{
   e.preventDefault();e.stopPropagation();
   if(button.disabled)return;
   const {currentPassword,newPassword,confirmation}=Object.fromEntries(new FormData(f));
   if(newPassword!==confirmation){message.textContent='两次输入的新密码不一致。';return}
   if(currentPassword===newPassword){message.textContent='新密码不能与当前密码相同。';return}
   if(newPassword.trim()!==newPassword||[...newPassword].length<15){message.textContent='新密码至少 15 个字符，首尾不能有空白。';return}
   button.disabled=true;message.textContent='正在保存…';
   try{
    await postLive('/api/me/password',{currentPassword,newPassword,confirmation});
    f.reset();location.replace('/login.html?changed=1');
   }catch(err){
    f.elements.currentPassword.value='';message.textContent=err.message;button.disabled=false;
   }
  };
 }
 async function start(){
  const [token,data]=await Promise.all([api('/api/csrf'),api('/api/workspace')]);
  if(location.protocol==='https:')ramTest=data.sandbox===true;
  csrf=token.token;apply(data);
  const control=document.querySelector('.account-control');
  control.innerHTML='<span class="chip">'+escapeHtml(data.name)+'</span><button class="secondary" id="change-password">修改密码</button><button class="secondary" id="reload-ledger">刷新</button><button class="secondary" id="signout">退出</button>';
  control.querySelector('#change-password').onclick=()=>changePassword(data.id);
  control.hidden=false;
  control.querySelector('#reload-ledger').onclick=()=>location.reload();
  control.querySelector('#signout').onclick=async()=>{
    await api('/api/logout',{method:'POST',headers:{'X-CSRF-TOKEN':csrf}});location.replace('/login.html');
  };
  document.querySelector('aside .foot').innerHTML=ramTest?'<small>RAM 测试环境 · 独立台账</small>':'<small>验收环境 · 云操作模拟</small>';
  if(data.role==='ceo')state.project=0;
  if(data.role==='developer')accounts.developer.label='开发成员 · '+data.name;
  if(ramTest)document.querySelector('aside .foot').textContent=state.connected?'阿里云测试号 · 真实下发':'阿里云测试号 · 暂停下发';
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
 app.addEventListener('click',e=>{
  if(!ramTest)return;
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
  const can=ramTest&&r?.arn&&r.status==='已生效'&&state.role==='developer'&&accountById(r.target)?.person===demoDeveloper().person;
  return r?'<section class="row"><h3>交付工作台角色</h3>'+roleRows([r])+(can?'<button class="secondary" data-cloud-session="'+r.id+'">领取 15 分钟 STS 会话</button>':'')+'</section>':'';
 }
 document.addEventListener('click',e=>{
  const id=e.target.closest('[data-cloud-session]')?.dataset.cloudSession;
  if(!id)return;
  openDialog('领取交付凭证','<form class="rule" id="role-sts"><p>凭证只显示一次。角色到期后将不能再次领取，已领取会话可能持续至过期。</p><label>工作台密码<input type="password" autocomplete="current-password" required></label><p class="form-result"></p><button class="primary">领取</button></form>');
  const form=document.getElementById('role-sts');
  form.onsubmit=async ev=>{
   ev.preventDefault();ev.stopPropagation();
   const input=form.querySelector('input'),proof=input.value;input.value='';
   const button=form.querySelector('button');button.disabled=true;
   try{
    const r=await postLive('/api/delivery-session',{account:id,proof});
    version=r.version;
    if(!form.isConnected)return;
    form.replaceChildren();
    for(const k of ['AccessKeyId','AccessKeySecret','SecurityToken','Expiration']){
     const label=document.createElement('label'),field=document.createElement('textarea');
     field.readOnly=true;field.value=r[k];label.textContent=k;label.append(field);form.append(label);
    }
    setTimeout(()=>{form.textContent='凭证已隐藏。'},60000);
   }catch(err){form.querySelector('.form-result').textContent=err.message;button.disabled=false}
  };
 });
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
  return '<section class="rule"><h3>自动创建交付角色</h3><p>'+escapeHtml(b.sender)+' · SafeProject = delivery-'+escapeHtml(b.batch.toLowerCase())+'</p><p>'+Object.values(roleOptions).join('、')+'</p><small>测试号会实际配置 RAM 角色及 OSS 目录读取权限。没有绑定账号或未连接时保留为待下发。传输人可在角色生效后领取 STS，公网流向不受限制。</small></section>'+
   (ramTest?'<label>复验 CEO 工作台密码<input name="password" type="password" required autocomplete="current-password"></label>':'');
 }

 function personalAk(){
  const pending=state.programKeys.find(k=>!k.root&&!k.targetKey&&k.status==='待审批');
  if(pending)return openDialog('个人 AK 申请','<p>申请 #'+pending.id+' 等待 CTO 审批。</p><p>'+escapeHtml(pending.purpose)+'</p>'+programSummary(pending));
  return programForm([]);
 }
 function policySummary(doc,title){
  return doc?'<details><summary>'+title+'</summary><pre class="access-json">'+escapeHtml(JSON.stringify(doc,null,2))+'</pre></details>':'';
 }
 // MySQL JSON may reorder object keys. Preserve arrays and compare statements by content.
 function statementKey(s){
  return JSON.stringify(s,(_,v)=>v&&typeof v==='object'&&!Array.isArray(v)?
   Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])):v);
 }
 async function reviewDetails(f,r){
  if(!r)return;
  const panel=document.createElement('section');
  panel.className='review-changes';
  const chosen=r.requestedPolicies||r.requested||[];
  panel.innerHTML='<h3>申请 #'+Number(r.id)+' · '+escapeHtml(r.actor||nameOf(r.applicant)||people[r.person]?.name||'')+'</h3>'+
   '<p>申请时间　'+escapeHtml(r.created||'—')+'</p>'+
   '<p>申请人勾选　'+escapeHtml(chosen.join('、')||(r.requestedDocument?'直接填写 JSON':'旧申请未记录勾选项'))+'</p>'+
   '<div data-delta></div>';
  f.prepend(panel);
  const delta=panel.querySelector('[data-delta]');
  if(!r.requestedDocument)return;
  const before=r.before||[],next=r.requestedDocument.Statement;
  const scopes=new Map();
  for(const s of next){
   if(s.Effect!=='Allow')continue;
   for(const arn of [s.Resource].flat()){
    const m=/^acs:oss:\*:\*:([a-z0-9-]+)(?:\/(.*)\*)?$/.exec(arn);
    if(!m)continue;
    const prefix=m[2]??String([s.Condition?.StringLike?.['oss:Prefix']||''].flat()[0]||'').replace(/\*$/,'');
    const scope=m[1]+'/'+prefix;
    if(!scopes.has(scope))scopes.set(scope,new Set());
    for(const action of [s.Action].flat())scopes.get(scope).add(action);
   }
  }
  for(const [scope,ops] of scopes){
   const group=document.createElement('div');
   group.innerHTML='<p>OSS 范围　'+escapeHtml(scope)+'</p><div class="oss-buttons">'+
    [['GetObject','下载'],['ListObjects','列举'],['PutObject','上传或覆盖'],['DeleteObject','删除']].map(([k,label])=>
    '<label><input type="checkbox" disabled '+(ops.has('oss:'+k)?'checked':'')+'> '+label+'</label>').join('')+'</div>';
   panel.insertBefore(group,delta);
  }
  const describe=(title,rows)=>rows.length?'<strong>'+title+' · '+rows.length+' 条</strong>'+rows.map(s=>
   '<p>'+escapeHtml((s.Effect==='Allow'?'允许':'拒绝')+' '+[s.Action].flat().join('、'))+
   '<br><small>资源　'+escapeHtml([s.Resource].flat().join('、'))+
   (s.Condition?'　条件　'+escapeHtml(JSON.stringify(s.Condition)):'')+'</small></p>').join(''):'';
  delta.textContent='正在对比原授权…';
  try{
   const prior=r.targetKey?state.programKeys.find(k=>k.id===r.previousGrant)?.approvedDocument:null;
   const old=prior?prior.Statement:(await Promise.all(before.map(k=>api('/api/ram/policy-document?key='+encodeURIComponent(k))))).flatMap(d=>d.Statement);
   const minus=(a,b)=>a.filter(x=>!b.some(y=>statementKey(x)===statementKey(y)));
   const kept=next.filter(x=>old.some(y=>statementKey(x)===statementKey(y)));
   delta.innerHTML=describe('申请新增',minus(next,old))+describe('申请移除',minus(old,next))+
    (kept.length?'<details><summary>保留 '+kept.length+' 条原授权</summary>'+describe('保留',kept)+'</details>':'');
  }catch{
   delta.innerHTML='<p>无法读取原策略，请手动核对变更。</p>'+describe('申请后的权限',next);
  }
 }
 function editor(f,box,initial,keys,allowEmpty=false){
  const panel=document.createElement('section');
  panel.className='policy-compose';
  panel.innerHTML='<details><summary>添加指定 OSS 桶或目录权限</summary><p class="muted">仅需指定桶时，直接在这里添加。已勾选的全局 OSS 策略仍会覆盖其他桶。</p>'+
   '<div class="oss-buttons"><label>桶名<input data-bucket placeholder="example-bucket"></label><label>目录前缀<input data-prefix placeholder="images/（可选）"></label></div>'+
   '<div class="oss-buttons">'+[['GetObject','下载'],['ListObjects','列举'],['PutObject','上传或覆盖'],['DeleteObject','删除']].map(([v,t])=>'<label><input type="checkbox" data-op value="'+v+'"> '+t+'</label>').join('')+
   '<button type="button" class="secondary" data-append>加入 JSON</button></div></details>'+
   '<div class="between"><h3>授权 JSON</h3><button type="button" class="secondary" data-pretty>格式化</button></div>'+
   '<small>可直接编辑。只下发最终 JSON，列表中的策略仅用作模板。</small>'+
   '<textarea aria-label="授权 JSON" data-document spellcheck="false" rows="12"></textarea><small role="status" data-count></small><p data-warning></p>';
  box.after(panel);
  const area=panel.querySelector('[data-document]'),warning=panel.querySelector('[data-warning]'),button=f.querySelector('.primary');
  let previous=initial?keys():[],generation=0,blocked=false;
  const cache=new Map(),empty=()=>({Version:'1',Statement:[]});
  const show=d=>{area.value=JSON.stringify(d,null,2);validate()};
  function parse(){
   const d=JSON.parse(area.value);
   if(d?.Version!=='1'||!Array.isArray(d.Statement))throw Error('请保留 Version "1" 和 Statement 数组');
   return d;
  }
  function validate(){
   button.disabled=true;
   const count=panel.querySelector('[data-count]');
   try{
    const d=parse(),bytes=new TextEncoder().encode(JSON.stringify(d)).length;
    count.textContent=d.Statement.length+' 条语句 · '+bytes+' / 6144 字节';
    if(bytes>6144)throw Error('超过单份策略长度，请精简 JSON。');
    if(!d.Statement.length&&!allowEmpty)throw Error('请从列表添加权限，或填写授权 JSON。');
    for(const s of d.Statement){
     if(!['Allow','Deny'].includes(s?.Effect)||![s.Action,s.Resource].every(v=>[v].flat().length&&[v].flat().every(x=>typeof x==='string'&&x.trim())))throw Error('每条语句都需要 Effect、Action 和 Resource。');
    }
    warning.textContent=!d.Statement.length?'将撤销本单管理的全部直接授权。':d.Statement.some(s=>s.Effect==='Allow'&&[s.Action].flat().some(a=>a==='*'||a.endsWith(':*')||a.startsWith('ram:')))?'含管理或通配权限，请核对操作和资源范围。':'';
    button.disabled=blocked;
    return d;
   }catch(err){warning.textContent=err.message}
  }
  area.oninput=validate;
  panel.querySelector('[data-pretty]').onclick=()=>{try{show(parse())}catch(e){warning.textContent=e.message}};
  panel.querySelector('[data-append]').onclick=()=>{
   try{
    const bucket=panel.querySelector('[data-bucket]').value.trim();
    let path=panel.querySelector('[data-prefix]').value.trim().replace(/^\/+|\/+$/g,'');
    const ops=[...panel.querySelectorAll('[data-op]:checked')].map(i=>'oss:'+i.value);
    if(!/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(bucket)||/[*?$]/.test(path)||!ops.length)throw Error('请填写桶名并选择操作，目录不能含通配符。');
    if(path)path+='/';
    const d=parse(),arn='acs:oss:*:*:'+bucket;
    if(ops.includes('oss:ListObjects')){
     const list={Effect:'Allow',Action:'oss:ListObjects',Resource:arn};
     if(path)list.Condition={StringLike:{'oss:Prefix':path+'*'}};
     d.Statement.push(list);
    }
    const actions=ops.filter(x=>x!=='oss:ListObjects');
    if(actions.length)d.Statement.push({Effect:'Allow',Action:actions,Resource:arn+'/'+path+'*'});
    show(d);
   }catch(e){warning.textContent=e.message}
  };
  async function load(k){
   if(!cache.has(k))cache.set(k,api('/api/ram/policy-document?key='+encodeURIComponent(k)).then(d=>{
    if(d.Version!=='1'||!Array.isArray(d.Statement))throw Error('无法读取 '+k);
    return d.Statement;
   }).catch(e=>{cache.delete(k);throw e}));
   return cache.get(k);
  }
  async function sync(){
   const seq=++generation,names=keys();
   blocked=true;button.disabled=true;area.readOnly=true;
   panel.querySelector('[data-append]').disabled=true;
   warning.textContent='正在读取阿里云策略…';
   try{
    const d=parse(),removed=previous.filter(k=>!names.includes(k)),added=names.filter(k=>!previous.includes(k));
    const chunks=await Promise.all([...removed,...added].map(load));
    if(seq!==generation)return;
    let changed=false;
    for(const list of chunks.slice(0,removed.length))for(const s of list){
     const i=d.Statement.findIndex(x=>statementKey(x)===statementKey(s));
     if(i>=0)d.Statement.splice(i,1);else changed=true;
    }
    for(const list of chunks.slice(removed.length))d.Statement.push(...list);
    previous=names;blocked=false;show(d);
    if(changed)warning.textContent='已保留手动修改过的语句，请核对最终 JSON。';
   }catch(e){
    if(seq!==generation)return;
    warning.textContent=e.message+' 修正后点击重试。';
    retry.hidden=false;
   }finally{
    if(seq===generation){area.readOnly=false;panel.querySelector('[data-append]').disabled=blocked;retry.hidden=!blocked}
   }
  }
  const retry=document.createElement('button');
  retry.type='button';retry.className='secondary';retry.textContent='重试生成';retry.hidden=true;retry.onclick=sync;panel.append(retry);
  show(initial||empty());
  f.addEventListener('change',e=>{if(e.target.matches('[data-pick],.catalog-picker'))sync()});
  if(!initial)sync();
  return validate;
 }
 function programSummary(k){
  return '<p>申请模板　'+escapeHtml(k.requestedPolicies?.join('、')||'自定义或历史申请')+'</p>'+
   policySummary(k.requestedDocument,'申请 JSON')+policySummary(k.approvedDocument,'批准 JSON')+
   (!k.approvedDocument&&k.policies?'<p>批准策略　'+escapeHtml(k.policies.join('、')||'无')+'</p>':'');
 }
 function latestProgram(k){
  return state.programKeys.filter(r=>r.targetKey===k.id&&r.bindings).sort((a,b)=>b.id-a.id)[0]||k;
 }
 async function programForm(groups,review,target){
  const item=target||review,project=item?!!item.root:groups.length>0;
  const title=(project?'项目':'个人')+(target||review?.targetKey?' AK 权限变更':' AK 申请');
  const current=target?latestProgram(target):null;
  openDialog((review?'审批':'')+title,'<form class="rule" id="'+(project||item?'program-form':'personal-ak-form')+'">'+
   '<h3>'+escapeHtml(item?nameOf(item.applicant):people[demoDeveloper().person].name)+' · 阿里云程序访问</h3>'+
   '<p class="muted">用于 SDK、程序或工具，不开通控制台，不继承个人 RAM 权限。'+(project?'仅用于项目生产。':'默认长期有效。')+'</p>'+
   (item?'<p>'+escapeHtml(item.project||'个人程序')+' · '+escapeHtml(item.masked||item.name)+' · '+escapeHtml(item.purpose)+'</p>'+(review?policySummary(review.requestedDocument,'查看申请原文'):'保留原 AK，只替换此程序身份的直接授权。'):
    project?'<label>生产项目<select name="root" required>'+groups.map(g=>'<option value="'+g.root+'">'+escapeHtml(g.name)+'</option>').join('')+'</select></label>':'')+
   '<h3>添加策略模板</h3><div data-list>正在读取可选策略…</div>'+
   (review?'<label>工作台登录密码<input data-proof type="password" autocomplete="current-password" required></label><p class="form-result" role="alert"></p><button disabled class="primary">确认并下发</button>':ramFooter(false,false))+'</form>',{wide:true});
  const f=dialog.querySelector('form'),result=f.querySelector('.form-result');
  reviewDetails(f,review);
  let read;
  f.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   if(f.querySelector('.primary').disabled)return;
   const fd=new FormData(f),policies=fd.getAll('policy'),document=read();
   if(!document||f.querySelector('.primary').disabled)return;
   if(review)return send('program',{operation:'approve',id:review.id,policies,document,approve:true},f);
   const reason=fd.get('reason').trim();
   if(!reason)return result.textContent='请填写申请原因。';
   send('program',{operation:'request',root:Number(fd.get('root')||0),targetKey:target?.id,requestedPolicies:policies,document,reason},f);
  };
  try{
   const data=await api('/api/ram/policies'+(target?'?refresh=true&account=program-'+target.id:''));
   if(target&&(!data.matched||data.name!==target.name))throw Error('程序身份或授权已变化，请核对云端绑定。');
   const initial=review?.requestedDocument;
   const box=f.querySelector('[data-list]');
   await changePicker(box,data,review,'policy');
   read=editor(f,box,initial,()=>new FormData(f).getAll('policy'),!!(review?.before?.length||(current?.bindings||current?.policies)?.length));
  }catch(err){result.textContent=err.message}
 }
 async function changePicker(box,data,review,field){
  const before=review?.before||data.attached||[];
  const selected=new Set(review?(review.requestedPolicies||review.requested||[]):before);
  // Earlier requests only stored additions. Infer retained items solely from submitted statements.
  if(review?.requestedDocument&&!review.fullSelection){
   const snapshot=new Set(review.requestedDocument.Statement.map(statementKey));
   await Promise.all(before.map(async k=>{
    try{
     const doc=await api('/api/ram/policy-document?key='+encodeURIComponent(k));
     if(doc.Statement.length&&doc.Statement.every(s=>snapshot.has(statementKey(s))))selected.add(k);
    }catch{ /* Original JSON remains visible when a historical template is unavailable. */ }
   }));
  }
  const names=new Set(data.available),rows=data.catalog.slice();
  for(const k of before){
   if(!k.startsWith('Custom/safe-lab-json-'))continue;
   names.add(k);
   if(!rows.some(p=>p.key===k))rows.push({key:k,name:k.slice(7),type:'Custom',description:'当前身份的自定义授权，可查看 JSON 或取消勾选'});
  }
  const missing=[...selected].filter(k=>!names.has(k));
  if(missing.length)throw Error('策略已不可用，请核对申请原文：'+missing.join('、'));
  policyPicker(box,rows,[...names],[...selected],field);
 }
 function policyPicker(box,catalog,names,selected,field){
  const options=new Set(names),chosen=new Set(selected.filter(k=>options.has(k)));
  const aliases={
   AliyunRAMFullAccess:'账号管理 账户管理 RAM 用户管理 子账号管理 角色管理 权限管理 AK 权限 AK管理 AccessKey 管理 访问密钥 创建账号 ram:CreateUser ram:DeleteUser ram:ListAccessKeys ram:CreateAccessKey ram:UpdateAccessKey ram:DeleteAccessKey',
   AliyunRAMReadOnlyAccess:'账号查询 账户查询 RAM 用户查询 AK 查询 访问密钥',
   AdministratorAccess:'管理员 全部权限 超级管理',
   AliyunOSSReadOnlyAccess:'对象存储 下载',AliyunECSReadOnlyAccess:'云服务器 实例'
  };
  const priority=['AliyunRAMFullAccess','AliyunRAMReadOnlyAccess','AdministratorAccess','AliyunOSSFullAccess','AliyunOSSReadOnlyAccess','AliyunECSFullAccess','AliyunECSReadOnlyAccess'];
  const rank=p=>priority.includes(p.name)?priority.indexOf(p.name):100;
  const rows=catalog.filter(p=>options.has(p.key)||(field!=='remove'&&p.managed))
    .sort((a,b)=>Number(chosen.has(b.key))-Number(chosen.has(a.key))||rank(a)-rank(b)||a.name.localeCompare(b.name));
  const size=8;
  let page=0;
  box.classList.add('catalog-picker');
  box.innerHTML='<div class="catalog-tools"><input type="search" aria-label="搜索策略" placeholder="搜索名称、描述，例如账号管理、AK、ECS"><select aria-label="策略类型"><option value="">全部类型</option><option value="System">系统策略</option><option value="Custom">自定义策略</option></select><button type="button" class="secondary" data-only>已选</button></div>'+
   '<div class="catalog-tags"></div><div class="catalog-notice"></div><div class="catalog-rows"></div><div class="catalog-nav"><small></small><button type="button" class="secondary">上一页</button><span></span><button type="button" class="secondary">下一页</button></div><div data-inputs></div>';
  const search=box.querySelector('input'),type=box.querySelector('select'),only=box.querySelector('[data-only]');
  const nav=box.querySelector('.catalog-nav'),[prev,next]=nav.querySelectorAll('button');
  const list=box.querySelector('.catalog-rows');
  let picked=false;
  function draw(keepRows=false){
   if(!keepRows)list.scrollTop=0;
   const q=search.value.trim().toLowerCase().replace(/\s/g,'');
   const matches=rows.filter(p=>(!picked||chosen.has(p.key))&&(!type.value||type.value===p.type)&&
     (q==='ak'?/accesskey|\bAK\b/i.test(p.name+' '+p.description+' '+(aliases[p.name]||'')):
      (p.name+p.description+(aliases[p.name]||'')).toLowerCase().replace(/\s/g,'').includes(q)));
   const pages=Math.max(1,Math.ceil(matches.length/size));page=Math.max(0,Math.min(page,pages-1));
   only.textContent=picked?'显示全部':'只看已勾选（'+chosen.size+'）';only.setAttribute('aria-pressed',String(picked));
   box.querySelector('[data-inputs]').innerHTML=[...chosen].map(k=>'<input type="hidden" name="'+field+'" value="'+escapeHtml(k)+'">').join('');
   box.querySelector('.catalog-tags').innerHTML=[...chosen].map(k=>'<button type="button" data-unpick="'+escapeHtml(k)+'">'+escapeHtml(k)+' ×</button>').join('');
   box.querySelector('.catalog-notice').textContent=field!=='remove'&&(chosen.has('AliyunRAMFullAccess')||chosen.has('AdministratorAccess'))?'高风险：可管理其他用户及其 AccessKey，可能改变整个账号的授权范围。':'';
   if(!keepRows)list.innerHTML=matches.slice(page*size,page*size+size).map(p=>{
    const note=p.managed?'由项目或授权流程管理，请到对应来源变更。':p.key==='AliyunRAMFullAccess'?'包含账号管理及 AK 的创建、查询、停用和删除。此策略授予 ram:*，并非仅管理 AK。':'';
    return '<div class="catalog-line"><label><input type="checkbox" data-pick="'+escapeHtml(p.key)+'" '+(chosen.has(p.key)?'checked ':'')+(p.managed?'disabled':'')+'><span><strong>'+escapeHtml(p.name)+'</strong> <small>'+(p.type==='System'?'系统':'自定义')+'</small>'+
     (/FullAccess$|^AdministratorAccess$/.test(p.name)?'<em>高权限</em>':'')+'<small class="catalog-desc">'+escapeHtml(p.description||'请查看策略 JSON')+'</small>'+(note?'<small class="catalog-desc">'+note+'</small>':'')+'</span></label><button type="button" class="rights-link" data-doc="'+escapeHtml(p.key)+'">JSON</button></div>';
   }).join('')||'<p class="muted">没有符合条件的策略</p>';
   nav.querySelector('small').textContent='共 '+matches.length+' 条';
   nav.querySelector('span').textContent=(page+1)+' / '+pages;
   prev.disabled=page===0;next.disabled=page+1>=pages;
   nav.hidden=pages===1&&matches.length===0;
  }
  search.onkeydown=e=>{if(e.key==='Enter')e.preventDefault()};
  search.oninput=type.onchange=()=>{page=0;draw()};
  only.onclick=()=>{picked=!picked;page=0;search.value='';type.value='';draw()};
  prev.onclick=()=>{page--;draw()};next.onclick=()=>{page++;draw()};
  box.addEventListener('change',e=>{
   const k=e.target.dataset.pick;if(!k||!options.has(k))return;
   if(e.target.checked)chosen.add(k);else chosen.delete(k);
   draw(!picked);
  });
  box.addEventListener('click',async e=>{
   const b=e.target.closest('button');if(!b)return;
   if(b.dataset.unpick){chosen.delete(b.dataset.unpick);draw();box.dispatchEvent(new Event('change',{bubbles:true}));return}
   if(!b.dataset.doc)return;
   const k=b.dataset.doc;
   openDialog(escapeHtml(k),'<pre class="access-json">正在读取阿里云默认版本…</pre>',{wide:true});
   const area=dialog.querySelector('pre');
   try{area.textContent=JSON.stringify(await api('/api/ram/policy-document?key='+encodeURIComponent(k)),null,2)}
   catch(err){area.textContent=err.message}
  });
  draw();
 }
 function ramFooter(review,cto){
  return '<label>'+(cto?'处理意见':'申请原因')+'<textarea name="reason" required rows="3" maxlength="500" placeholder="'+(cto?'说明处理依据':'说明项目、用途及所需访问范围')+'"></textarea></label>'+
   (cto?'<label>工作台登录密码<input type="password" data-proof required autocomplete="current-password"></label>':'')+
   '<p class="form-result" role="alert"></p><div class="oss-buttons"><button disabled class="primary" value="submit">'+(cto?'确认并下发':'提交给 CTO')+'</button>'+
   (review?'<button class="secondary oss-reject" formnovalidate value="reject">驳回</button>':'')+'</div>';
 }
 async function ramApply(review){
  const person=review?.person??demoDeveloper().person;
  const existing=ownedRamAccounts({person})[0];
  const pending=state.grants.find(g=>g.person===person&&g.status==='待 CTO 审批');
  if(!review&&existing){
   openDialog('RAM 申请','<p>你已开通个人工作台账号。</p><h3>'+escapeHtml(existing.name)+'</h3><div class="oss-buttons"><button class="primary" data-personal-edit="'+existing.id+'">RAM 权限变更</button><button class="secondary" id="close-ram">申请注销</button></div>');
   dialog.querySelector('#close-ram').onclick=()=>{
    if(pending)return openDialog('已有待审批申请','<p>申请 #'+pending.id+' 正在审批。</p>');
    openDialog('注销 RAM 账号','<form class="rule"><p>'+escapeHtml(existing.name)+' · 请先移除项目、角色与直接授权。</p><label>注销原因<textarea required maxlength="1000" name="reason"></textarea></label><p class="form-result"></p><button class="primary">提交给 CTO</button></form>');
    const f=dialog.querySelector('form');
    f.onsubmit=e=>{e.preventDefault();e.stopPropagation();send('account',{operation:'close',content:f.elements.reason.value.trim()},f)};
   };
   return;
  }
  if(!review&&pending)return openDialog('RAM 申请','<p>申请 #'+pending.id+' 正在等待 CTO 审批。</p><p>'+escapeHtml(pending.content)+'</p>'+policySummary(pending.requestedDocument,'申请 JSON'));
  openDialog(review?'审批 RAM 申请':'RAM 申请','<form class="rule" id="ram-create"><h3>'+escapeHtml(people[person].name)+' · 阿里云个人控制台</h3><p class="muted">用于登录阿里云控制台，不创建长期 AK。个人策略与项目授权分开管理。</p>'+
   (review?'<p>申请原因　'+escapeHtml(review.content)+'</p>'+policySummary(review.requestedDocument,'查看申请原文')+'<label>RAM 用户名<input name="newName" required pattern="safe-lab-[a-z0-9\\-]{1,32}" value="safe-lab-'+['zhao','wang','zhou'][person]+'"></label>':'')+
   '<h3>添加策略模板</h3><div data-list>正在读取可选策略…</div>'+ramFooter(review,!!review)+'</form>',{wide:true});
  const f=dialog.querySelector('#ram-create');
  reviewDetails(f,review);
  let read;
  f.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   const fd=new FormData(f),policies=fd.getAll('policy'),content=fd.get('reason').trim(),approve=e.submitter?.value!=='reject';
   if(!content)return f.querySelector('.form-result').textContent='请填写说明。';
   if(approve&&f.querySelector('.primary').disabled)return;
   const document=approve?read():undefined;
   if(approve&&(!document||f.querySelector('.primary').disabled))return;
   if(review)return send('accountReview',{document,id:review.id,approve,note:content,policies,newName:fd.get('newName').trim(),direction:'attach'},f);
   send('account',{operation:'create',requestedPolicies:policies,document,content},f);
  };
  try{
   const data=await api('/api/ram/policies');
   const box=f.querySelector('[data-list]');
   policyPicker(box,data.catalog,data.available,review?.requestedPolicies||[],'policy');
   if(!existing)read=editor(f,box,review?.requestedDocument,()=>new FormData(f).getAll('policy'));
   if(existing)f.querySelector('.form-result').textContent='申请人已绑定 RAM 账号，请驳回。';
  }catch(err){f.querySelector('[data-list]').textContent=err.message}
 }
 async function ramChange(a,review){
  const cto=state.role==='cto';
  const extra=accountGrants(a.id).filter(r=>r.personal);
  openDialog(review?'审批 RAM 权限变更':'RAM 权限变更','<form class="rule" id="ram-change"><h3>'+escapeHtml(people[a.person].name+' · '+a.name)+'</h3>'+
   '<p class="muted">JSON 仅替换平台管理的个人直接授权。项目、角色及独立桶授权继续生效。</p>'+
   (review?'<p>申请原因　'+escapeHtml(review.reason)+'</p>'+policySummary(review.requestedDocument,'查看申请原文'):'')+
   '<div data-cloud-policies>正在核对云端策略…</div>'+
   (!review&&extra.length?'<details><summary>历史独立桶授权（本次保留）</summary>'+extra.map(r=>'<button type="button" class="secondary" data-oss-change="'+r.id+'">'+escapeHtml(r.name)+'</button>').join('')+'</details>':'')+
   ramFooter(review,cto)+'</form>',{wide:true});
  const f=dialog.querySelector('#ram-change'),area=f.querySelector('[data-cloud-policies]'),button=f.querySelector('.primary');
  reviewDetails(f,review);
  let read;
  f.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   const reason=f.elements.reason.value.trim(),approve=e.submitter?.value!=='reject';
   if(!reason)return f.querySelector('.form-result').textContent='请填写原因或意见。';
   if(approve&&button.disabled)return;
   const document=approve?read():undefined,policies=new FormData(f).getAll('add');
   if(approve&&(!document||button.disabled))return;
   if(review)return send('personalReview',{id:review.id,approve,note:reason,policies,document},f);
   send('personal',{account:a.id,policies,document,reason},f);
  };
  try{
   const data=await api('/api/ram/policies'+(review?'':'?account='+encodeURIComponent(a.id)+'&refresh=true'));
   const before=review?review.before:data.attached;
   if(!review&&(!data.matched||data.name!==a.name))throw Error('账号或授权已变化，请重新核对。');
   area.innerHTML='<p>'+(review?'申请前直接授权':'阿里云当前直接授权')+'　'+escapeHtml(before.join('、')||'无')+'</p>'+
    (data.other?.length?'<small>其他来源保留　'+escapeHtml(data.other.join('、'))+'</small>':'')+
    '<h3>'+(review?'申请后勾选的权限':'勾选要保留或新增的权限')+'</h3><div data-add></div>';
   const box=area.querySelector('[data-add]');
   await changePicker(box,data,review,'add');
   read=editor(f,area,review?.requestedDocument,()=>new FormData(f).getAll('add'),!!before.length);
  }catch(err){area.textContent='无法核对云端策略：'+err.message}
 }
 function livePanel(){
  const cto=state.role==='cto';
  if(cto&&state.page==='overview'){
   const panel=document.createElement('section');
   panel.className='panel section-space';
   panel.innerHTML='<h2>阿里云实测 · 最近一小时</h2><form class="oss-buttons"><input aria-label="ECS 地域" value="cn-hangzhou" required pattern="[a-z]{2}-[a-z0-9\\-]{2,28}"><button class="secondary">查询云端</button></form><p role="status">输入 ECS 地域 ID 查询实例数。OSS 流量按云账号统计，不等于客户签收量。</p>';
   app.querySelector('.java-hint')?.after(panel);
   if(!panel.isConnected)app.prepend(panel);
   panel.querySelector('form').onsubmit=async e=>{
    e.preventDefault();
    const result=panel.querySelector('p'),btn=panel.querySelector('button');
    result.textContent='正在向阿里云查询…';btn.disabled=true;
    try{
     const r=await postLive('/api/cloud/metrics',{region:panel.querySelector('input').value.trim()});
     const bytes=v=>typeof v==='number'?v.toLocaleString()+' B':v;
     result.textContent=r.region+' · ECS '+(r.ecsError||r.instances+' 台')+'　OSS 账号公网流出 '+bytes(r.UserInternetSend)+'　内网流出 '+bytes(r.UserIntranetSend);
    }catch(err){result.textContent=err.message}finally{btn.disabled=false}
   };
  }
  if(!state.programMode||!(state.page==='access'||cto&&state.page==='permission-review'))return;
  const panel=document.createElement('section');
  panel.className='panel section-space';
  const groups=cto?[]:currentProjects().filter(g=>ossRequests.find(r=>r.id===g.root)?.creator===demoDeveloper().person);
  panel.innerHTML='<div class="between"><h2>程序密钥</h2>'+(groups.length?'<button class="secondary" data-program="request">项目 AK 申请</button>':'')+'</div><p class="muted">独立程序身份，不开通控制台。审批通过后按所选策略授权，停用后才可删除密钥。</p>'+
    state.programKeys.map(k=>{
     const btn=(op,title)=>'<button class="secondary" data-program="'+op+'" data-id="'+k.id+'">'+title+'</button>';
     const status=({Active:'使用中',Inactive:'已停用',Deleted:'已删除'})[k.keyState]||k.status;
     const controls=cto?(k.status==='待审批'?btn('approve','批准并下发')+btn('reject','驳回'):k.keyState==='Active'?btn('disable','停用密钥'):k.keyState==='Inactive'?btn('delete','删除密钥'):''):k.keyState==='Active'?btn('show','验证后查看')+btn('change','AK 权限变更'):'';
     return '<article class="row"><div class="between"><strong>'+(k.targetKey?'权限变更 · ':'')+escapeHtml(k.project||'个人程序')+' · '+escapeHtml(k.masked||'#'+k.id)+'</strong>'+chip(escapeHtml(status),k.keyState==='Active'?'good':'')+'</div><p>'+escapeHtml(k.purpose)+'</p>'+programSummary(k)+(k.keyState&&latestProgram(k)!==k?policySummary(latestProgram(k).approvedDocument,'当前生效 JSON'):'')+'<small>'+escapeHtml(nameOf(k.applicant))+' · '+escapeHtml(k.created)+'　'+escapeHtml(k.by||'待审批')+'　'+escapeHtml(k.note||'')+'</small><div class="oss-buttons">'+controls+'</div></article>';
    }).join('');
  panel.onclick=e=>{
   const b=e.target.closest('[data-program]');if(!b)return;
   const operation=b.dataset.program,id=Number(b.dataset.id);
   if(operation==='change'){
    const pending=state.programKeys.find(k=>k.targetKey===id&&k.status==='待审批');
    if(pending)return openDialog('AK 权限变更','<p>申请 #'+pending.id+' 正在等待 CTO 审批。</p>'+programSummary(pending));
    return programForm([],null,state.programKeys.find(k=>k.id===id));
   }
   if(operation==='request')return programForm(groups);
   if(operation==='approve')return programForm([],state.programKeys.find(k=>k.id===id));
   let fields=operation==='reject'?'<label>说明<textarea required maxlength="400" name="reason"></textarea></label>':'';
   fields+='<label>工作台登录密码<input data-proof type="password" autocomplete="current-password" required></label>';
   openDialog(b.textContent,'<form class="rule" id="program-form">'+fields+'<p role="status" class="form-result"></p><button class="primary">'+escapeHtml(b.textContent)+'</button></form>');
   const f=document.getElementById('program-form');
   f.onsubmit=async ev=>{
    ev.preventDefault();ev.stopPropagation();
    const fd=new FormData(f);
    if(operation!=='show')return send('program',{operation,id,root:Number(fd.get('root')),policies:fd.getAll('policy'),reason:fd.get('reason'),approve:operation!=='reject'},f);
    const field=f.querySelector('[data-proof]'),proof=field.value;field.value='';
    try{
     const r=await postLive('/api/program/reveal',{account:String(id),proof});
     version=r.version;
     if(!f.isConnected)return;
     f.innerHTML='<p>AccessKey ID</p><code></code><p>AccessKey Secret</p><code></code><small>请勿发到群聊或写入代码。</small>';
     const codes=f.querySelectorAll('code');codes[0].textContent=r.id;codes[1].textContent=r.secret;
     setTimeout(()=>{if(f.isConnected)f.textContent='明文已隐藏，请重新验证。'},30000);
    }catch(err){f.querySelector('.form-result').textContent=err.message}
   };
  };
  app.append(panel);
 }
 function postLive(path,data){
  return api(path,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-TOKEN':csrf},body:JSON.stringify(data)});
 }
 return {ramApply,ramChange,personalAk,livePanel,groupRoles,roleReview,deliveryRole,deliveryCards,approvalRole,flow,reveal,notices,start,send,addProof,aliases,sessionCards};
})();
reviewBridge.start().catch(()=>{app.textContent='加载失败，请刷新或重新登录。'});
