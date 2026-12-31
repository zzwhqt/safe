// Java mode uses the same UI as index.html. The server is authoritative for the local ledger.
const reviewBridge=(()=>{
 let csrf,version,identity,busy=false;
 const cloudConfirm=()=>state.corporate?'company-ram':'test-ram';
 const cloudLabel=()=>state.corporate?'公司阿里云':'测试阿里云';
 const aliases={xiaoyang:'xiaoyang',lihong:'lihong',wang:'zhao.yu',zhao:'lin.xiao',zhou:'zhou.ming',cto:'cto.chenming'};
 const initialPolicies=ramAccounts.map(a=>({id:a.id,policies:[...a.policies],grants:{...a.policyGrants}}));
 const nameOf=id=>members.find(m=>m.account===aliases[id])?.name||id;
 let waiting=0;
 let channel;
 try{channel=new BroadcastChannel('workspace-refresh')}catch{}
 function commandError(err,form){
  const result=err.status===409&&form?.isConnected&&form.querySelector('.form-result');
  if(!result)return notify(err.message,'bad');
  result.dataset.conflict='';
  result.setAttribute('role','alert');
  result.textContent=err.message;
  result.scrollIntoView({block:'nearest'});
  form.addEventListener('input',()=>{result.textContent='';delete result.dataset.conflict},{once:true});
  if(!dialog.contains(result))notify(err.message,'bad');
 }
 async function api(path,options={}){
  const foreground=!options.signal;
  const loader=document.querySelector('#request-progress');
  if(foreground&&++waiting===1)loader.showPopover();
  try{
   const request=()=>fetch(path,{cache:'no-store',...options});
   let response;
   try{response=await request()}catch(error){
    if(!(error instanceof TypeError)||path!=='/api/workspace/commands'||!options.headers?.['Idempotency-Key']||options.headers['X-Confirm-Cloud'])throw error;
    response=await request();
   }
   if(response.status===401){location.replace('/login.html');throw Error('请重新登录')}
   if(!response.ok){
    const info=await response.json().catch(()=>({}));
    throw Object.assign(Error(info.message||'操作未完成，请刷新并检查登录状态'),{status:response.status});
   }
   if(options.method==='POST'&&path==='/api/workspace/commands')channel?.postMessage('refresh');
   return response.status===204?null:await response.json();
  }finally{
   if(foreground&&--waiting===0)loader.hidePopover();
  }
 }
 function apply(data){
  if(identity&&identity!==data.id){location.reload();return}
  identity=data.id;version=data.version;
  savedNotices=data.prefs||{};
  state.executions=data.executions||[];
  state.executionVersion=data.executionVersion;
  state.accountAlerts=data.accountAlerts;
  state.securityGroups=data.securityGroups;
  state.descriptionVersion=data.descriptionVersion;
  state.pipelineVersion=data.pipelineVersion;
  state.meterVersion=data.meterVersion;
  state.removals=data.removals||[];
  state.identityRemovals=data.identityRemovals||[];
  if(data.corporate){
   members.length=0;
   // 历史授权以人员下标关联，在目录缺少对应成员时保留空位。
   people.length=teamIds.length;
   for(let i=0;i<teamIds.length;i++)people[i]={name:'未关联成员',team:'',key:''};
   for(const a of ramAccounts){delete a.maskedKey;delete a.grantedBy;}
   for(let i=ramPolicies.length-1;i>=0;i--)if(ramPolicies[i].type==='Custom')ramPolicies.splice(i,1);
   for(const m of data.teamDirectory||[]){
    if(!m.supported&&m.login!=='cto')continue;
    aliases[m.login]??=m.login;
    members.push({account:aliases[m.login],name:m.name,job:m.supported?'项目成员':'CTO'});
   }
   if(!members.some(m=>m.account===data.account))members.push({name:data.name,account:data.account});
  }
  for(const m of data.teamDirectory||[]){
   if(!m.supported)continue;
   const existing=teamIds.indexOf(m.id);
   if(existing>=0){
    people[existing].name=m.name;
    const entry=members.find(member=>member.account===aliases[m.login]);
    if(entry)entry.name=m.name;
    continue;
   }
   if(!m.id.startsWith('ram-user-'))continue;
   const person=teamIds.length;
   teamIds.push(m.id);aliases[m.login]=m.login;
   people.splice(person,0,{login:m.login,name:m.name,team:'项目成员',cloud:'未绑定',identity:'未绑定',key:'',read:0,write:0});
   if(!data.corporate)members.push({account:m.login,name:m.name,job:'项目成员'});
   ramAccounts.push({id:m.id,person,name:m.login,active:false,policies:[],policyGrants:{}});
  }
  state.tagRequests=data.tagRequests||[];
  state.creationReads=data.creationReads||[];
  state.viewReads=data.viewReads||[];
  state.corporate=!!data.corporate;
  state.userName=data.name;
  state.userAccount=data.account;
  state.approver=data.approver;
  state.role=data.role;state.projectRoles=data.projectRoles||[];
  state.loginId=data.id;
  state.personIndex=teamIds.indexOf(data.ramAccountId);
  state.developerAccount=data.account;
  state.person=state.role==='developer'?demoDeveloper().person:state.person;
  ossRequests.splice(0,ossRequests.length,...(data.oss||[]));
  state.grants=data.grants||[];state.myApplications=data.myApplications||[];
  state.programKeys=data.programKeys||[];
  state.archivedRam=data.archivedRam||[];
  state.companyAvailable=!!data.companyAvailable;
  state.importedChanges=data.importedChanges||[];
  state.workloads=data.workloads||[];state.sharedAk=data.sharedAk||[];state.ecsGroups=data.ecsGroups||[];

  state.teamDirectory=data.teamDirectory||[];
  state.groupDirectory=data.groupDirectory||[];
  state.linkedGroups=data.linkedGroups||[];
  state.programMode=!!data.programMode;
  personalChanges.splice(0,personalChanges.length,...(data.personal||[]));
  if(!ramTest)for(const seed of initialPolicies){
   const a=accountById(seed.id);
   a.policies=seed.policies.slice();a.policyGrants={...seed.grants};
  }
  if(!ramTest)for(const r of [...personalChanges].reverse()){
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
    a.active=!!target;a.permissionDescription=target?.permissionDescription;a.policies=target?.policies||[];a.policyGrants={};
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
  state.rules=state.corporate?[]:prefs.rules||[];
  if(!state.corporate)for(const [k,v] of Object.entries(prefs.investigations||{}))Object.assign(investigations[k],v);
  readDashboardNotices.clear();deletedDashboardNotices.clear();
  for(const id of prefs.read||[])readDashboardNotices.add(id);
  for(const id of prefs.deleted||[])deletedDashboardNotices.add(id);
  for(const p of data.projects){
   if(p.deletedAt)continue;
   if(p.completion?.label==='确认项目完成')p.completion.label='确认订单完成';
   for(const e of p.rosterEvents||[])e.label=e.label.replace('项目人员','订单人员');
   const s=p.spec,leaders=p.ownerIds||[p.ownerId],name=leaders.map(nameOf).join("、"),created=Date.parse(p.createdAt);
   const project={id:p.id,orderVersion:p.orderVersion,kind:'delivery',name:s.name,owner:name,ownerAccount:aliases[p.ownerId],
    leaders,participants:[p.ownerId,...s.memberIds],
    ownerAccounts:leaders.map(id=>aliases[id]),rosterEvents:p.rosterEvents||[],projectMemberAccounts:s.memberIds.map(id=>aliases[id]),customer:s.customer,deadline:timelineTimeFormat.format(Date.parse(s.deadline)).replace(' ','T').slice(0,16),
    deliveryHours:s.targetSeconds/3600,planBytes:s.targetBytes,createdOn:beijingDate(created),batches:[],stored:true,completion:p.completion,
    creation:makeTimelineEvent('创建订单',nameOf(p.createdBy||p.ownerId),'订单计划 '+formatGb(s.targetBytes)+' · 订单成员 '+((p.initialMembers||s.memberIds).map(nameOf).join('、')||'无'),{subject:s.name,at:created,source:'服务器时间'})};
   memberProjects.push(project);
   for(const b of p.deliveries||[]){
    Object.assign(b,{name:s.name,owner:name,customer:s.customer});
    for(const e of b.timeline||[])if(e.label==='创建交付申请'&&e.note)e.note=e.note.replace(/^所属项目 /,'所属订单 ');
    b.manifest=makeManifest(b,b.revision);
    if(b.authorization){
     Object.assign(b.authorization,{manifestId:b.manifest.id,source:b.readSource,target:b.target,scopes:deliveryWriteScopes(b.target),readScopes:deliveryReadScopes(b.readSource,b.ossAccess)});
     recordApprovalEvidence(b);recordBatchTraffic(b,b.pipelineBytes??Math.round((b.gb??0)*1e9));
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
  const data={...fields,op,project,orderVersion:getProject(project)?.orderVersion,batch:op==='new-delivery'?undefined:b?.batch,manifest:record.sourceVersion||record.manifest};
  if(op==='new-delivery'||op==='revise-delivery'){
   if(record.sender){
    const ids=(getProject(project)?.participants||[]).filter(id=>nameOf(id)===record.sender);
    if(ids.length===1)data.senderId=ids[0];
   }
   const binding=boardFormSnapshots.get(form)?.pipeline;
   if(binding)data.pipeline=binding;
   data.viewers=readViewers(form);
   if(!data.viewers)return;
  }
  if(op==='delivery-approval')data.viewers=b.viewers||[];
  if(op==='delivery-approval'&&deliveryTransfer(b.ossAccess)){
   data.ossAccess=b.ossAccess;
   data.wholeBuckets=deliveryWholeBuckets(b.readSource);
  }
  const proof=password||exceptionPassword;
  const liveRole=ramTest&&(op==='delivery-approval'||(b?.programId||roleBy(b?.roleId)?.arn)&&
    (op==='ak-extension-review'&&record.decision==='approve'||['stop-delivery','completion'].includes(op)));
  if(liveRole){
   if(!confirm('本次操作会同步变更'+cloudLabel()+'中的交付授权。确认继续？'))return;
  }
  if(form)for(const field of form.querySelectorAll('[type=password]'))field.value='';
  busy=true;
  const source=dialogView;
  try{
   const response=await api('/api/workspace/commands',{method:'POST',headers:{'Content-Type':'application/json',
    ...(liveRole?{'X-Confirm-Cloud':cloudConfirm()}:{}),'X-CSRF-TOKEN':csrf,'Idempotency-Key':crypto.randomUUID()},body:JSON.stringify({version,action:'flow',data,proof})});
   if(op==='new-delivery'){deliveryDrafts.delete(project);if(form)form.dataset.form='saved'}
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
   notify(['new-delivery','revise-delivery','ak-extension-request'].includes(op)?'申请已提交':op==='delivery-approval'?'交付审批已通过':op==='withdraw-application'?'申请已撤回':'操作已完成');
  }catch(err){
   commandError(err,form);
  }finally{busy=false}
 }
 let savedNotices={},noticeSaving=false,noticeChanged=false;
 async function notices(){
  noticeChanged=true;
  if(noticeSaving)return;
  noticeSaving=true;
  try{
   while(noticeChanged){
    noticeChanged=false;
    const data={op:'notices',read:[...readDashboardNotices],deleted:[...deletedDashboardNotices]};
    const result=await api('/api/workspace/commands',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-TOKEN':csrf,'Idempotency-Key':crypto.randomUUID()},body:JSON.stringify({version,action:'flow',data})});
    savedNotices=result.prefs;
    if(!noticeChanged)restoreNotices();
   }
  }catch(err){restoreNotices();notify('通知状态保存失败，已恢复。'+err.message,'bad')}
  finally{noticeSaving=false}
 }
 function restoreNotices(){
  readDashboardNotices.clear();deletedDashboardNotices.clear();
  for(const id of savedNotices.read||[])readDashboardNotices.add(id);
  for(const id of savedNotices.deleted||[])deletedDashboardNotices.add(id);
  render();
 }
 async function reveal(form,owner,proof){
  form.elements.password.value='';
  const submit=form.querySelector('.primary');
  if(submit.disabled)return;
  submit.disabled=true;
  try{
   const data=await api('/api/console-login',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-TOKEN':csrf},body:JSON.stringify({account:owner.account,proof})});
   if(!form.isConnected||owner!==dialogHistory.at(-1))return;
   downloadCredentials('ram',{login:data.login,password:data.password});
   returnDialog();
  }catch(err){form.querySelector('.form-result').textContent=err.message}
  finally{submit.disabled=false}
 }

 function addProof(form){
  if(!form||state.role!=='cto'||!['personal-edit','oss-project','member-review','account-review'].includes(form.dataset.form))return;
  const approval=form.querySelector('[value=approve]:is(button)');
  if(approval)approval.textContent=ramTest?'批准并下发':'批准并记录';
  if(ramTest){
   const note=document.createElement('p');
   note.className='warning';
   note.textContent=state.connected?'确认后将实际修改'+cloudLabel()+'。驳回不触发云操作。':'控制用户未就绪，仅可驳回。';
   form.querySelector('.form-result').before(note);
  }
  const label=document.createElement('label');
  label.innerHTML='复验工作台 CTO 密码<input type="password" required maxlength="128" autocomplete="current-password" data-proof>';
  form.querySelector('.form-result').before(label);
 }
 function successMessage(action,data,cloud){
  if(action==='rotateAk')return '新 AK 已托管，旧 AK 已停用。请及时更新使用方。';
  if(action==='createTeam')return '已创建项目组';
  if(action==='renameTeam')return cloud?'已修改项目组名称并同步云组名':'已修改工作台组名';
  if(action==='bindCloudTeam')return '已绑定用户组归属和用途';
  if(action==='renameRam'||action==='renameCloudTeam')return '已更新名称并核对云端身份';
  if(action==='program'&&data.operation==='visibility')return '已更新可见成员';
  if(data.approve===false||data.operation==='reject')return '申请已驳回';
  if(action==='removeIdentity')return '删除申请已提交，等待 CTO 审批';
  if(action==='removeIdentityReview')return '已批准并完成删除';
  if(action==='createMember')return '工作台账号已创建';
  if(action==='resetMemberPassword')return '工作台密码已重置，员工下次登录须改密';
  if(action==='tagReview')return '标签审批已记录，现有云端权限未更改';
  if(['archiveRam','archiveCompanyRam'].includes(action))return '已登记 RAM 用户及名下 AK 的归属和用途';
  if(action==='team'&&data.op==='create')return '组已创建，尚未授权';
  if(action==='deleteTeam')return state.removals.some(x=>x.root===data.root&&x.status==='待审批')?'删除申请已提交 CTO':'组已删除';
  if(action==='resolveExecution')return '核对已记录，已解除暂停，原操作未重试';
  if(action==='withdraw')return '申请已撤回';
  if(action==='project')return '订单已创建';
  if(action==='deleteIdentity')return data.kind==='memberOnly'?'已删除人员，云权限保留':'删除已完成';
  if(action==='team'&&data.op==='members'&&state.role==='cto')return '成员已变更';
  if(cloud)return data.op==='members'?'成员已变更':'权限已变更';
  return data.approve?'审批已记录':'申请已提交';
 }
 async function send(action,data,form){
  if(busy)return;
  if(state.role==='cto'&&data.document&&(action==='directRam'||action==='personal'||action==='program'&&data.operation==='request'&&!data.root&&!state.programKeys.find(k=>k.id===data.targetKey)?.root)){
   const actions=['ram:CreateAccessKey','ram:CreateLoginProfile','ram:UpdateLoginProfile'];
   if(!data.document.Statement.some(s=>s.Effect==='Deny'&&s.Resource==='*'&&!s.Condition&&Array.isArray(s.Action)&&statementKey([...new Set(s.Action)].sort())===statementKey([...new Set(actions)].sort())))
    data.document.Statement.push({Effect:'Deny',Action:actions,Resource:'*'});
  }
  if(data.document)data.guards=form.ossGuards||[];
  if(data.document&&form.policyNotes)data.notes=form.policyNotes(data.document);
  busy=true;
  const field=form.querySelector('[data-proof]'),proof=field?.value;
  if(field)field.value='';
  const binding=form.dataset.localOnly==='true'||['removeIdentity','registerGrants','createTeam','bindCloudTeam','createMember','resetMemberPassword','tagReview'].includes(action)||action==='archiveRam'||action==='archiveCompanyRam';
  const cloud=ramTest&&field&&data.approve!==false&&!binding&&(action!=='renameTeam'||form.cloudGroups.length>0);
  const localMembership=form.dataset.localOnly==='true'&&data.approve!==false;
  if(cloud&&!['deleteTeam','removeTeamReview','removeIdentityReview','syncTeam','deleteIdentity','rotateAk'].includes(action)){
   if(!state.connected&&action!=='projectRole'){
    busy=false;
    form.querySelector('.form-result').textContent=state.cloudState||'云账号未连接，请稍后重试。';
    return;
   }
   const names=(data.ids||ossRequests.find(r=>r.id===data.id)?.ids||[]).map(id=>accountById(id)?.name);
   const group=action==='ecsGroupReview'&&state.ecsGroups.find(r=>r.id===data.id);
   const creating=action==='accountReview'&&state.grants.find(r=>r.id===data.id&&r.operation==='create');
   const memberLabel=action==='directRam'?nameOf(data.member):creating?people[creating.person]?.name:'';
   const target=action==='imported'&&data.uid?.startsWith('group:')?importByUid(data.uid)?.name:data.name&&data.newName?data.name+' → '+data.newName:group?group.principal+' / '+group.resourceGroup+' / '+groupActions(data.permissions):action==='program'?data.member||state.programKeys.find(k=>k.id===(data.targetKey||data.id))?.name:memberLabel||accountById(data.target)?.name||data.newName||accountById(data.account||personalChanges.find(r=>r.id===data.id)?.account)?.name||names.join('、');
   const list=data.document?'\n将以此 JSON 替换本次管理的授权：\n'+JSON.stringify(data.document,null,2):Array.isArray(data.policies)?'\n策略：'+(data.policies.join('、')||'无'):'';
   const guards=(data.guards||[]).map(g=>'\n禁止覆盖：'+g.bucket+'/'+g.prefix+' · '+g.region).join('');
   const imported=action==='importedReview'&&state.importedChanges.find(x=>x.id===data.id);
   const work=action==='workloadReview'&&state.workloads.find(x=>x.id===data.id);
   const details=work?(work.revoke?'解绑并删除 ':'创建并绑定 ')+work.role+' · '+work.region+' · '+work.instances.join('、'):imported?imported.name+'\n解除绑定　'+(data.remove.join('、')||'无')+'\n新增权限　'+JSON.stringify(data.document):target+list;
   const scope=action==='renameTeam'?'同步修改以下云组名\n'+form.cloudGroups.join('\n'):'请确认表单里的策略和成员范围。';
   if(!confirm('确认实际修改'+cloudLabel()+'？\n目标：'+details+guards+'\n'+scope)){busy=false;return}
  }
  if(data.document&&form.applicationTags){
   const tags=form.applicationTags();
   if(Object.keys(tags).length)data.document.applicationTags=tags;
  }
  const buttons=[...form.querySelectorAll('button')].filter(x=>!x.disabled);
  buttons.forEach(b=>b.disabled=true);
  const source=dialogView,parent=dialogHistory.at(-1);
  try{
   const result=await api('/api/workspace/commands',{method:'POST',headers:{'Content-Type':'application/json',
    ...(localMembership?{'X-Confirm-Cloud':'local-members'}:cloud?{'X-Confirm-Cloud':cloudConfirm()}:{}),'X-CSRF-TOKEN':csrf,'Idempotency-Key':crypto.randomUUID()},body:JSON.stringify({version,action,data,proof})});
   const unchanged=source===dialogView;
   apply(result);
   if(unchanged&&action==='registerGrants'&&parent)returnDialog();
   else if(unchanged||action==='renameTeam'&&dialogView===parent)closeDialog();
   if(action==='project'){
    workFilterState.projects={status:'pending',query:''};
    sessionStorage.setItem('safe.newOrder.'+identity,'pending');setDemoRoute('projects');
    const saved=data.name&&memberProjects.find(x=>x.stored&&x.name===data.name);
    if(saved&&unchanged)openProjectDetail(saved.id);
   }else render();
   notify(result.syncResult||successMessage(action,data,cloud),'good');
   if(unchanged)form.afterCreate?.();
  }catch(err){
   commandError(err,form);
  }finally{busy=false;buttons.forEach(b=>b.disabled=false)}
 }
 function newPasswordFields(){
  return '<label>新密码<input type="password" name="newPassword" required autocomplete="new-password" minlength="8" maxlength="128"></label>'+
   '<small>8–128 个字符，首尾不能有空白。建议使用一组容易记住的长词句。</small>'+
   '<label>确认新密码<input type="password" name="confirmation" required autocomplete="new-password" maxlength="128"></label>';
 }
 function changePassword(login,initial=false){
  openDialog('修改密码','<form id="password-change" class="rule">'+
   '<p>工作台账号　<strong>'+escapeHtml(login)+'</strong></p>'+
   (initial?'<p class="warning">首次登录须先修改工作台密码，保存后重新登录。</p>':'')+
   '<input hidden name="username" autocomplete="username" value="'+escapeHtml(login)+'">'+
   '<label>当前密码<input type="password" name="currentPassword" required autocomplete="current-password" maxlength="128"></label>'+
   newPasswordFields()+
   '<p class="muted">保存后所有设备都需重新登录。审批和查看密钥时请用新密码。不会更改阿里云 RAM 密码或 AK。</p>'+
   '<p role="alert" class="form-result"></p><button class="primary">保存并重新登录</button></form>');
  const f=dialog.querySelector('#password-change'),message=f.querySelector('[role=alert]'),button=f.querySelector('button');
  f.onsubmit=async e=>{
   e.preventDefault();e.stopPropagation();
   if(button.disabled)return;
   const {currentPassword,newPassword,confirmation}=Object.fromEntries(new FormData(f));
   if(newPassword!==confirmation){message.textContent='两次输入的新密码不一致。';return}
   if(currentPassword===newPassword){message.textContent='新密码不能与当前密码相同。';return}
   if(newPassword.trim()!==newPassword||[...newPassword].length<8||newPassword.length>128){message.textContent='新密码需要 8–128 个字符，首尾不能有空白。';return}
   button.disabled=true;message.textContent='正在保存…';
   try{
    await postLive('/api/me/password',{currentPassword,newPassword,confirmation});
    f.reset();location.replace('/login.html?changed=1');
   }catch(err){
    f.elements.currentPassword.value='';message.textContent=err.message;button.disabled=false;
   }
  };
 }
 function watchWorkspace(){
  const status=document.createElement('small');
  status.setAttribute('role','status');
  document.querySelector('#reload-ledger').before(status);
  let checking=false;
  const blocked=()=>dialog.open&&(!dialogView?.refresh||dialogHistory.length||dialogView.revealed||dialog.querySelector('form'))||
   app.querySelector('input:focus,textarea:focus,select:focus,[contenteditable]:focus');
  async function sync(){
   if(checking||busy||document.hidden||!navigator.onLine)return;
   checking=true;
   try{
    const current=await api('/api/workspace/version',{signal:AbortSignal.timeout(8000)});
    if(current.securityGroups&&current.securityGroups.revision!==state.securityGroups?.revision){
     state.securityGroups=current.securityGroups;
     navigationCounts();
     app.querySelector('[data-security-watch]')?.reload();
     const tab=app.querySelector('.ac-center:has([data-security-watch] .head button) [data-security-tab]');
     if(tab)tab.textContent='安全组'+(current.securityGroups.count?' '+current.securityGroups.count:'');
    }
    if(current.accountAlerts&&current.accountAlerts.revision!==state.accountAlerts?.revision){
     state.accountAlerts=current.accountAlerts;
     navigationCounts();
     app.querySelector('[data-account-alerts]')?.reload();
    }
    if(current.version===version&&current.executionVersion===state.executionVersion&&current.pipelineVersion===state.pipelineVersion&&current.meterVersion===state.meterVersion&&current.descriptionVersion===state.descriptionVersion){status.textContent='自动同步中';return}
    if(blocked()){status.textContent='有更新，可继续编辑，提交时核对';return}
    const since=version;
    const data=await api('/api/workspace',{signal:AbortSignal.timeout(20000)});
    if(busy||blocked()||since!==version||data.version===version&&data.executionVersion===state.executionVersion&&data.pipelineVersion===state.pipelineVersion&&data.meterVersion===state.meterVersion&&data.descriptionVersion===state.descriptionVersion)return;
    if(data.initialPassword||data.id!==identity){location.reload();return}
    const view=dialog.open?dialogView:null;
    const scroll=dialog.querySelector('.dialog-content')?.scrollTop;
    const expanded=[...document.querySelectorAll('.business-timeline[open] summary strong')].map(d=>d.textContent);
    const executionsOpen=app.querySelector('[data-executions]')?.open;
    const batch=projects[state.project]?.batch;
    apply(data);
    if(batch)state.project=projects.findIndex(x=>x.batch===batch);
    render();
    if(executionsOpen)app.querySelector('[data-executions]')?.setAttribute('open','');

    if(view){
     view.refresh();
     if(dialogView===view)closeDialog();
     else{
      for(const d of dialog.querySelectorAll('.business-timeline'))if(expanded.includes(d.querySelector('summary strong')?.textContent))d.open=true;
      dialog.querySelector('.dialog-content').scrollTop=scroll;
     }
    }
    status.textContent='自动同步中';
   }catch{status.textContent='同步中断，正在重试'}
   finally{checking=false}
  }
  setInterval(sync,2000);
  document.addEventListener('visibilitychange',sync);
  window.addEventListener('focus',sync);
  channel?.addEventListener('message',sync);
  app.addEventListener('focusout',()=>{if(status.textContent.startsWith('有更新'))setTimeout(sync,0)});
  dialog.addEventListener('close',sync);
  window.addEventListener('online',sync);
  window.addEventListener('offline',()=>{status.textContent='网络已断开'});
  sync();
 }
 async function signOut(){
  await api('/api/logout',{method:'POST',headers:{'X-CSRF-TOKEN':csrf}});
  location.replace('/login.html');
 }
 async function start(){
  const [token,data]=await Promise.all([api('/api/csrf'),api('/api/workspace')]);
  csrf=token.token;
  // 首次登录只返回身份和改密标记，此时还没有完整的工作台数据。
  if(data.initialPassword){
   app.innerHTML='<h1>首次登录</h1><p>修改工作台密码后即可使用工作台。</p>'+
    '<button class="primary" id="initial-password">修改工作台密码</button> <button class="secondary" id="signout">退出登录</button>';
   const open=()=>changePassword(data.id,true);
   app.querySelector('#initial-password').onclick=open;
   app.querySelector('#signout').onclick=signOut;
   open();
   return;
  }
  if(location.protocol==='https:'){
   if(!data.sandbox)throw Error('未连接工作台服务');
   ramTest=true;
  }
  apply(data);
  if(sessionStorage.getItem('safe.newOrder.'+identity)==='pending')workFilterState.projects.status='pending';
  const control=document.querySelector('.account-control');
  control.innerHTML='<span class="chip">'+escapeHtml(data.name)+'（'+escapeHtml(data.id)+'）</span><button class="secondary" id="change-password">修改密码</button><button class="secondary" id="reload-ledger">刷新</button><button class="secondary" id="signout">退出</button>';
  control.querySelector('#change-password').onclick=()=>changePassword(data.id);
  control.hidden=false;
  control.querySelector('#reload-ledger').onclick=()=>location.reload();
  control.querySelector('#signout').onclick=signOut;
  document.querySelector('aside .foot').innerHTML=ramTest?'<small>RAM 测试环境 · 独立台账</small>':'<small>验收环境 · 云操作模拟</small>';
  if(data.role==='ceo')state.project=0;
  if(data.role==='developer')accounts.developer.label='开发成员 · '+data.name;
  if(ramTest)document.querySelector('aside .foot').textContent=cloudLabel()+(state.connected?' · 审批后真实下发':' · 暂停下发');
  await synchronizeDemoClock();
  watchWorkspace();
  setDemoRoute(allowedPage(initialPage)?initialPage:accounts[data.role].home);
  document.querySelector('aside nav').hidden=false;
 }
 function sessionCards(){
  const cto=state.role==='cto', cards=[];
  for(const a of currentCards()){
   for(const g of accountGrants(a.id)){
    if(!g.cloudPolicy||!sessionTypes(g).length)continue;
    const ticket=state.tickets.find(t=>t.grant_id===g.id&&t.actor===state.teamDirectory.find(m=>m.id===a.id)?.login);
    if(!cto&&!ticket)continue;
    const action=ticket?(cto?'查看待领取':'下载临时凭证'):'下发临时会话';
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
  const action=cto?'下发临时会话':'下载临时凭证';
  const bound=state.tickets.find(t=>t.id===ticket),types=sessionTypes(g);
  const editable=cto&&!ticket;
  const mode=editable?types[0]:bound?.tagKey?'ECS':'OSS';
  if(!types.includes(mode))return openDialog(action,'<p>会话范围已变化，请刷新。</p>');
  openDialog(action,'<h3>'+escapeHtml(g.name)+'</h3><p>'+escapeHtml(people[a.person].name+' · '+a.name)+'</p>'+
   (editable?'<label>授权范围<select data-session-mode>'+types.map(t=>'<option>'+t+'</option>').join('')+'</select></label>':'<h3>'+mode+'</h3>')+
   '<div data-session-ecs>'+tagInfo(groupTags(g))+(editable&&groupTags(g).length>1?'<label>本次会话归属标签<select data-sts-tag>'+groupTags(g).filter(v=>ecsSession(g,'SafeProject',v).Statement.some(s=>s.Effect==='Allow')).map(v=>'<option>'+escapeHtml(v)+'</option>').join('')+'</select></label>':'')+(editable&&groupTags(g).length===1?'<div class="ecs-top"><label>附加标签键（可选）<input data-session-key placeholder="标签键" maxlength="64"></label><label>附加标签值<input data-session-value placeholder="标签值" maxlength="128"></label></div>':'')+'</div><div data-session-preview></div>'+
   '<p class="warning">仅发放所选范围。10 分钟内领取一次，领取后有效 15 分钟。'+(cto?'':'下载的 JSON 文件未加密，请妥善保管。')+'</p>'+
   (cto&&ticket?'<p>等待员工本人领取</p>':'<form class="rule" data-sts-form><label>复验工作台登录密码<input type="password" autocomplete="current-password" required maxlength="128"></label><p role="alert" class="form-result"></p>'+accessActions('<button class="primary">'+action+'</button>')+'</form>'));
  const f=dialog.querySelector('[data-sts-form]');
  const select=dialog.querySelector('[data-session-mode]'),ecs=dialog.querySelector('[data-session-ecs]'),preview=dialog.querySelector('[data-session-preview]');
  function refresh(){
   ecs.hidden=(select?.value||mode)!=='ECS';
   let scope,params={};
   if(ecs.hidden)scope=g.approvedDocument?ossSession(g):null;
   else{
    const key=editable?ecs.querySelector('[data-session-key]')?.value.trim()||'':bound.tagKey;
    const value=editable?ecs.querySelector('[data-session-value]')?.value.trim()||'':bound.tagValue;
    if((key||value)&&(!/^[A-Za-z0-9_.-]{1,64}$/.test(key)||!/^[\p{L}0-9_.-]{1,128}$/u.test(value)||editable&&/^safeproject$/i.test(key))){
     preview.textContent='请填写完整的附加标签，使用字母、数字、点、下划线或短横线。';return null;
    }
    params={tagKey:key||'SafeProject',tagValue:value||ecs.querySelector('[data-sts-tag]')?.value||groupTag(g)};
    scope=ecsSession(g,params.tagKey,params.tagValue);
   }
   if(scope&&!scope.Statement.some(s=>s.Effect==='Allow')){preview.textContent='没有匹配该标签的已批准权限。';return null}
   preview.innerHTML=scope?'<div class="grant-grid">'+scope.Statement.map(s=>policyTile({rows:[s]})).join('')+'</div>'+policySummary(scope,'查看临时权限 JSON'):policyJSON(g.final);
   return params;
  }
  if(select)select.onchange=refresh;
  ecs.oninput=refresh;refresh();
  if(!f)return;
  f.onsubmit=async e=>{
   e.preventDefault();e.stopPropagation();
   if(busy||!state.connected)return;
   const params=refresh();if(!params)return;
   if(cto&&!confirm('确认在'+cloudLabel()+'创建或复用专用角色，并允许 '+a.name+' 领取以上范围的临时凭证？'))return;
   const field=f.querySelector('input'),proof=field.value;
   field.value='';busy=true;f.querySelector('button').disabled=true;
   try{
    const result=await api('/api/test-sessions'+(cto?'':'/collect'),{method:'POST',
     headers:{'Content-Type':'application/json','X-CSRF-TOKEN':csrf,'X-Confirm-Cloud':cloudConfirm()},
     body:JSON.stringify(cto?{grant:g.id,target,proof,...params}:{ticket,proof})});
    if(cto){
     apply(result);if(f.isConnected)closeDialog();render();notify('已下发，请员工在 10 分钟内领取');
    }else{
     state.tickets=state.tickets.filter(t=>t.id!==ticket);
     if(f.isConnected){
      downloadCredentials('sts',result);
      closeDialog();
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
 function groupRoles(group){
  const rows=roleList().filter(r=>r.root===group.root&&!['已撤回','已撤销','已驳回'].includes(r.status));
  return '<section><div class="head"><h3>项目角色</h3>'+((state.role==='cto'||ownsGroup(group))?'<button class="secondary" data-role-new="'+group.id+'">创建角色</button>':'')+'</div>'+
   (roleRows(rows)||'<small>可为指定成员单独设置工作台权限。</small>')+'</section>';
 }
 function deliveryCards(){
  return roleList().filter(r=>r.batch&&!r.root&&accountById(r.target)?.person===audience()&&!['已撤销','已驳回','已撤回'].includes(r.status))
   .map(r=>rightsCard('RAM','blue',r.project,r.batch+' · '+r.status,'data-role-info="'+r.id+'"','data-role-info="'+r.id+'"','查看角色'));
 }
 function ownRole(r){
  return ramTest&&state.role==='developer'&&r?.arn&&r.status==='已生效'&&
   currentCards().some(c=>c.id===r.target&&c.account===r.username);
 }
 function deliveryTags(row,fallback){
  return packagingMode(row?.ossAccess)||row?.sharedDelivery?'<p>标签范围　'+tagSummary(row)+'</p>':tagInfo(fallback);
 }
 function deliveryRole(b){
  if(['待审批','已拒绝','已撤回'].includes(b.status))return '';
  const r=roleBy(b.roleId),group=currentProjects().find(g=>g.root===b.groupRoot);
  if(!r&&!group)return '';
  const link=group?'<button class="secondary" data-delivery-team="'+group.id+'">查看所属组与项目 AK</button>':'';
  return (r?roleRows([r]):'')+link;
 }
 document.addEventListener('click',e=>{
  const id=e.target.closest('[data-delivery-team]')?.dataset.deliveryTeam;
  if(!id)return;
  const group=currentProjects().find(g=>g.id===Number(id));
  if(group)teamDetail(group);
 });
 function roleProof(){return '<label>复验工作台密码<input type="password" data-proof required autocomplete="current-password" maxlength="128"></label>'}
 function roleCards(r){
  const groups=permissionGroups(values(r.policy?.Statement));
  if(!groups.length)return '<p class="muted">此记录未保存角色策略。</p>';
  const headings={'ecs:DescribeInstances':roleOptions.view,'ecs:RunInstances':roleOptions.create,
   'ecs:StartInstance':roleOptions.operate,'ecs:DeleteInstance':roleOptions.release,
   'ecs:CreateImage':roleOptions.image,'ess:DescribeScalingGroups':'管理弹性伸缩组',
   'ecs:DescribeRegions':'查询实例创建选项'};
  // Delivery policies store GetObject before ListObjects for the same directory.
  const cards=[];
  for(const c of groups){
   const last=cards.at(-1);
   if(c.path&&last?.path===c.path&&last.rows.length===1&&
      values(last.rows[0].Action).includes('oss:GetObject')&&values(c.rows[0].Action).join()==='oss:ListObjects'&&
      last.rows[0].Effect===c.rows[0].Effect)last.rows.push(...c.rows);
   else cards.push(c);
  }
  return '<div class="grant-grid" data-role-cards>'+cards.map(c=>{
   const action=values(c.rows[0]?.Action)[0];
   const heading=action==='oss:ListMultipartUploads'?'整桶任务列表 / '+values(c.rows[0].Resource).map(x=>x.split(':').at(-1)).join('、'):
    Object.hasOwn(headings,action)?headings[action]:'';
   return policyTile({...c,purpose:r.purpose},{heading,status:escapeHtml(r.status)});
  }).join('')+'</div>';
 }
 function roleInfo(r){
  const arn=/^acs:ram::([0-9]+):role\/(.+)$/.exec(r.arn||'');
  const uid=arn&&arn[2]===r.role?arn[1]:'—';
  return '<section class="role-info">'+facts([
   ['成员账号',escapeHtml(roleMember(r))],['状态',statusText(r.status)],
   ['角色名',escapeHtml(r.role)],['主账号 UID',uid],
   ['审批人',escapeHtml(r.by||(r.status==='待审批'?'待审批':'—'))],
   ['有效期',r.until?timelineTimeFormat.format(r.until):r.batch?'至停传或完成':'至撤销'],
   ['申请原因',escapeHtml(r.purpose||(r.batch?'交付审批自动配置':'—'))],
   ['绑定批次',escapeHtml(r.batch||'—')]
  ])+'</section>';
 }
 function roleDialog(g,r){
  const cto=state.role==='cto',pending=r?.status==='待审批',update=cto&&r?.status==='已生效'&&!r.batch&&r.root,edit=!r||cto&&pending||update;
  const action=!r?'request':pending?'approve':['待连接','待绑定账号'].includes(r.status)?'retry':'revoke';
  const buttons=!r?'<button class="primary">'+(cto?'创建并下发':'提交给 CTO')+'</button>':!cto||['已撤销','已驳回','已撤回'].includes(r.status)?'':
    pending?'<label>驳回原因<textarea name="note" maxlength="400"></textarea></label><div class="actions"><button class="primary" value="approve">批准并创建</button><button class="secondary oss-reject" value="reject">驳回</button></div>':
    '<div class="actions">'+(update?'<button class="primary" value="edit">保存角色权限</button>':'')+(action==='retry'?'<button class="primary" value="retry">重新下发</button>':'')+'<button class="secondary oss-reject" value="revoke">撤销角色授权</button></div>';
  const target=r?'':'<label>指定项目成员<select name="target">'+g.ids.map(id=>'<option value="'+id+'">'+escapeHtml(roleMember({target:id}))+'</option>').join('')+'</select></label>';
  const fields=ownRole(r)&&state.teamDirectory.some(m=>m.id===r.target&&m.console)?ramLoginFields():null;
  const login=r?'<section class="role-login"><h3>所属 RAM 账号</h3>'+
   (fields?credentialGroup(fields)+'<small>仅本人验密下载。自行修改过的云端密码不会同步。</small>':
    '<p>'+escapeHtml(r.username||'未绑定')+'</p>'+(ownRole(r)?'<small>平台没有此个人 RAM 账号的可查看密码。</small>':''))+'</section>':'';
  const roleTitle=update?'编辑角色权限':r?'审批选择':'角色权限';
  const choices=Object.entries(roleOptions).map(([key,title])=>'<label class="permission-action"><input type="checkbox" value="'+key+'" name="right" '+((r?.permissions||['view']).includes(key)?'checked':'')+'>'+title+'</label>').join('');
  const rights=!edit?'':employeeAccess()?'<fieldset class="access-options"><legend>'+roleTitle+'</legend><div class="option-grid">'+choices+'</div></fieldset>':'<h3>'+roleTitle+'</h3>'+choices;
  openDialog(r?'项目角色详情':'创建项目角色',
   (r?roleInfo(r)+login+deliveryTags(r,r.instanceTags||r.tag)+'<section class="role-permissions"><h3>'+(pending?'申请的角色权限':'角色权限')+'</h3>'+roleCards(r)+'</section>':
    '<h3>'+escapeHtml(g.name)+'</h3>'+tagInfo(groupTags(g))+'<p class="muted">成员用个人 RAM 登录后切换角色。创建实例时需填写上述标签。创建权限含购买页的网络、镜像、价格、安全组等只读查询。</p>')+
   '<form class="rule" data-form="project-role">'+target+rights+
   (r?(r.policy?'<details class="branch"><summary>策略 JSON</summary><pre class="access-json">'+escapeHtml(JSON.stringify(r.policy,null,2))+'</pre></details>':'')+
    '<details class="branch"><summary>操作记录</summary>'+(r.history||[]).map(h=>'<p>'+escapeHtml(h.at+' · '+h.actor+' · '+h.action+' · '+h.status)+'</p>').join('')+(r.note?'<p>处理意见　'+escapeHtml(r.note)+'</p>':'')+'</details>':
   '<label>用途说明<textarea required maxlength="400" name="purpose"></textarea></label>'+dateTimeField('until','有效期至（可选，留空至撤销）'))+
   (buttons&&cto?roleProof():'')+'<p class="form-result" role="alert"></p>'+(r?buttons:accessActions(buttons))+'</form>',{wide:true,credentials:fields});
  if(fields)dialogView.account=r.target;
  const f=dialog.querySelector('form');
  if(f.elements.until)f.elements.until.required=false;
  f.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   if(!buttons)return;
   const fd=new FormData(f),operation=e.submitter?.value||action,permissions=fd.getAll('right');
   const fail=msg=>f.querySelector('.form-result').textContent=msg;
   if(operation==='reject'&&!fd.get('note')?.trim())return fail('请填写驳回原因');
   if(['approve','request','edit'].includes(operation)&&!permissions.length)return fail('请选择角色权限');
   send('projectRole',{operation,id:r?.id,root:g?.root,target:r?.target||fd.get('target'),purpose:fd.get('purpose'),until:fd.get('until'),permissions,note:fd.get('note'),approve:operation!=='reject'},f);
  };
 }
 document.addEventListener('click',e=>{
  const b=e.target.closest('[data-role-new],[data-role-info]');
  if(!b)return;
  const g=currentProjects().find(x=>x.id===Number(b.dataset.roleNew)),r=roleBy(b.dataset.roleInfo);
  if(g||r)roleDialog(g,r);
 });
 function viewerSummary(project,ids=[]){
  const all=ids.includes('*'),members=project?.participants||[],leaders=project?.leaders||[];
  const list=members.filter(id=>all||leaders.includes(id)||ids.includes(id));
  const mode=all?'全体项目成员':ids.length?'指定成员及负责人':'仅项目负责人';
  return mode+' · '+escapeHtml(list.map(nameOf).join('、')||'暂无成员');
 }
 function viewerPicker(project,ids=[],label='项目 AK'){
  if(!project)return '';
  const {participants,leaders}=project,all=ids.includes('*');
  const others=participants.filter(id=>!leaders.includes(id));
  return '<fieldset class="rule viewer-picker"><legend>'+label+' 下载范围</legend>'+
   '<select data-viewer-mode aria-label="下载范围"><option value="owners">仅项目负责人</option>'+
   '<option value="all" '+(all?'selected':'')+'>全体项目成员</option>'+
   (others.length?'<option value="selected" '+(!all&&ids.length?'selected':'')+'>指定成员及负责人</option>':'')+'</select>'+
   (project.batches?'':'<small>负责人始终可见　'+escapeHtml(leaders.map(nameOf).join('、'))+'</small>'+
   '<small class="viewer-all">随项目成员增减自动更新　'+escapeHtml(others.map(nameOf).join('、'))+'</small>')+
   '<div class="permission-actions viewer-choices">'+others.map(id=>'<label class="permission-action"><input type="checkbox" data-viewer value="'+escapeHtml(id)+'" '+(ids.includes(id)?'checked':'')+'>'+escapeHtml(nameOf(id))+'</label>').join('')+'</div>'+
   (project.batches?'':'<small>下载凭据需验证本人的工作台密码。</small>')+'<span role="alert" class="decision-rejected-text">请勾选至少一位成员，或选择仅项目负责人。</span></fieldset>';
 }
 function readViewers(form){
  const mode=form.querySelector('[data-viewer-mode]').value;
  if(mode==='all')return ['*'];
  if(mode==='owners')return [];
  const ids=[...form.querySelectorAll('[data-viewer]:checked')].map(el=>el.value);
  if(ids.length)return ids;
  form.querySelector('.viewer-picker').classList.add('validate-viewers');
 }

 function personalAk(){
  const pending=state.programKeys.find(k=>!k.root&&!k.console&&!k.targetKey&&k.status==='待审批');
  if(pending)return openDialog('个人 AK 申请','<p>申请 #'+pending.id+' 等待 CTO 审批。</p><p>'+escapeHtml(pending.purpose)+'</p>'+programSummary(pending));
  openDialog('申请个人 AK','<form class="rule"><p>仅限程序调用，不能登录控制台。初始无业务权限，加入组后继承共享 AK 权限。</p><p class="form-result"></p>'+accessActions('<button class="primary">提交给 CTO</button>')+'</form>');
  const f=dialog.querySelector('form');
  f.onsubmit=e=>{e.preventDefault();e.stopPropagation();send('program',{operation:'request',root:0,requestedPolicies:[]},f)};
 }
 // The catalog and cloud reconciliation can finish in either order.
 function loadingPolicies(){
  const view=dialogView;
  if(!view.loader){
   const spinner=document.createElement('button');
   spinner.type='button';spinner.className='policy-loader';
   spinner.setAttribute('aria-label','正在加载权限，点击返回');
   spinner.onclick=()=>returnDialog();
   dialog.append(spinner);
   view.loader={spinner,count:0,focus:document.activeElement};
   spinner.focus({preventScroll:true});
  }
  const loader=view.loader;
  loader.count++;
  return ()=>{
   if(--loader.count)return;
   loader.spinner.remove();delete view.loader;
   if(dialogView===view)(dialog.contains(loader.focus)?loader.focus:dialog.querySelector('#dialog-title'))?.focus({preventScroll:true});
  };
 }

 // Align unchanged JSON tokens first, then compare characters in changed values.
 function compareParts(left,right,changed,same){
  const a=Array.from(left),b=Array.from(right);
  let i=0,j=0,m=a.length,n=b.length;
  while(i<m&&i<n&&a[i]===b[i])i++;
  j=i;
  while(m>i&&n>j&&a[m-1]===b[n-1]){m--;n--}
  const out=a.slice(0,i).map(same);
  // Bound work for oversized imported policies or very long single-line values.
  if((m-i)*(n-j)>1000000||i===m||j===n){
   out.push(...changed(a.slice(i,m),b.slice(j,n)));
  }else{
   const width=n-j+1,dp=new Uint16Array((m-i+1)*width);
   const at=(x,y)=>(x-i)*width+y-j;
   for(let x=m-1;x>=i;x--)for(let y=n-1;y>=j;y--){
    dp[at(x,y)]=a[x]===b[y]?1+dp[at(x+1,y+1)]:Math.max(dp[at(x+1,y)],dp[at(x,y+1)]);
   }
   let x=i,y=j;
   while(x<m||y<n){
    const start=x,end=y;
    while(x<m&&y<n&&a[x]!==b[y]){
     if(dp[at(x+1,y)]>=dp[at(x,y+1)])x++;else y++;
    }
    if(x===m||y===n){x=m;y=n}
    if(x>start||y>end)out.push(...changed(a.slice(start,x),b.slice(end,y)));
    if(x<m&&y<n){out.push(same(a[x++]));y++}
   }
  }
  return out.concat(a.slice(m).map(same));
 }
 // Reorder only the comparison baseline. Never serialize a sorted copy of the draft for display.
 function alignKeys(old,draft){
  if(!old||!draft||typeof old!=='object'||typeof draft!=='object')return old;
  if(Array.isArray(old)){
   if(!Array.isArray(draft))return old;
   const matches=new Map(draft.map(row=>[statementKey(row),row]));
   return old.map((row,i)=>matches.get(statementKey(row))??alignKeys(row,draft[i]));
  }
  const keys=new Set([...Object.keys(draft),...Object.keys(old)]);
  return Object.fromEntries([...keys].filter(k=>Object.hasOwn(old,k)).map(k=>[k,alignKeys(old[k],draft[k])]));
 }
 function policyDiff(box,prior,doc,raw){
  if(!doc||statementKey(prior)===statementKey(doc)){box.replaceChildren();return}
  const source=raw??JSON.stringify(doc,null,2);
  const tokens=s=>[...s.matchAll(/(\s*)("(?:[^"\\]|\\.)*"|[{}\[\],:]|[^\s{}\[\],:"]+)/g)];
  const before=tokens(JSON.stringify(alignKeys(prior,doc),null,2)),after=tokens(source);
  const valuesOf=list=>list.map(t=>t[2]);
  const mark=(tag,s)=>s?'<'+tag+'>'+escapeHtml(s)+'</'+tag+'>':'';
  const chars=(a,b)=>[mark('del',a.join(''))+mark('ins',b.join(''))];
  // Keep every space and newline with its token, including line breaks removed from the draft.
  let i=0,j=0;
  const same=()=>{i++;return escapeHtml(after[j++][0])};
  const edits=(a,b)=>{
   const removed=before.slice(i,i+a.length),added=after.slice(j,j+b.length);
   i+=a.length;j+=b.length;
   if(a.length===1&&b.length===1)return [added[0][1]+compareParts(a[0],b[0],chars,escapeHtml).join('')];
   const rawText=tokens=>tokens.map(t=>t[0]).join('');
   return [mark('del',rawText(removed))+mark('ins',rawText(added))];
  };
  const diff=compareParts(valuesOf(before),valuesOf(after),edits,same).join('')+source.match(/\s*$/)[0];
  box.innerHTML='<pre tabindex="0" aria-label="授权 JSON"><span>'+diff+'</span></pre>';
  box.firstElementChild.jsonSource=source;
 }

 function policySummary(doc,title){
  return doc?'<details><summary>'+title+'</summary><pre class="access-json">'+escapeHtml(JSON.stringify(doc,null,2))+'</pre></details>':'';
 }
 // MySQL JSON may reorder object keys. Preserve arrays and compare statements by content.
 function statementKey(s){
  return JSON.stringify(s,(_,v)=>v&&typeof v==='object'&&!Array.isArray(v)?
   Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])):v);
 }
 function reviewDetails(f,r,old){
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
  const next=r.requestedDocument.Statement;
  const scopes=new Map();
  for(const s of next){
   if(s.Effect!=='Allow')continue;
   for(const arn of [s.Resource].flat()){
    const m=/^acs:oss:\*:\*:([a-z0-9-]+|\*)(?:\/(.*)\*)?$/.exec(arn);
    if(!m)continue;
    const prefix=m[2]??String([s.Condition?.StringLike?.['oss:Prefix']||''].flat()[0]||'').replace(/\*$/,'');
    const scope=m[1]+'/'+prefix;
    if(!scopes.has(scope))scopes.set(scope,new Set());
    for(const action of [s.Action].flat())scopes.get(scope).add(action);
   }
  }
  for(const [scope,ops] of scopes){
   const group=document.createElement('div');
   group.innerHTML='<p>OSS 范围　'+escapeHtml(ossLabel(scope))+'</p><div class="oss-buttons">'+
    [['GetObject','下载'],['ListObjects','列举'],['PutObject','上传或覆盖'],['DeleteObject','删除']].map(([k,label])=>
    '<label><input type="checkbox" disabled '+(ops.has('oss:'+k)?'checked':'')+'> '+label+'</label>').join('')+'</div>';
   panel.insertBefore(group,delta);
  }
  const describe=(title,rows)=>rows.length?'<details><summary>'+title+' '+rows.length+' 条规则</summary>'+ruleBreakdown(rows)+'</details>':'';
  const minus=(a,b)=>a.filter(x=>!b.some(y=>statementKey(x)===statementKey(y)));
  const kept=next.filter(x=>old.some(y=>statementKey(x)===statementKey(y)));
  delta.innerHTML=describe('申请新增',minus(next,old))+describe('申请移除',minus(old,next))+
   (kept.length?'<details><summary>保留 '+kept.length+' 条原授权</summary>'+describe('保留',kept)+'</details>':'');
 }
 const titles={ASRSFullAccess:'混合云存储设备管理权限',AliyunRAMReadOnlyAccess:'权限管理只读权限',AliyunRAMFullAccess:'权限管理完全访问',AliyunOSSReadOnlyAccess:'对象存储只读权限',AliyunOSSFullAccess:'对象存储完全访问',AliyunECSReadOnlyAccess:'云服务器只读权限',AliyunECSFullAccess:'云服务器完全访问',AdministratorAccess:'管理员全部权限'};
 const services={asrs:'混合云存储设备',ecs:'云服务器',oss:'对象存储',ram:'权限管理',accessanalyzer:'权限审计',vpc:'专有网络',sts:'临时访问',rds:'云数据库'};
 const operations={'asrs:*':'管理混合云存储设备（全部操作）','ram:CreateServiceLinkedRole':'创建服务关联角色','ram:GenerateCredentialReport':'生成凭证报告','oss:ListBuckets':'列举账号全部桶名','oss:GetBucketInfo':'查看桶信息','oss:ListObjects':'列举文件','oss:GetObject':'下载','oss:PutObject':'上传或覆盖','oss:DeleteObject':'删除','vpc:DescribeVpcs':'查看专有网络','vpc:DescribeVSwitches':'查看交换机','*':'所有操作'};
 Object.assign(operations,{
  'oss:ListParts':'查看已上传分片','oss:AbortMultipartUpload':'中止分片上传','oss:ListMultipartUploads':'列举全桶进行中的分片上传任务',
  'ecs:DescribeInstanceStatus':'查看实例状态','ecs:DescribeInstanceMonitorData':'查看实例监控',
  'ecs:StartInstances':'批量启动','ecs:StopInstances':'批量停止','ecs:RebootInstances':'批量重启','ecs:DeleteInstances':'批量释放',
  'ecs:DescribeRegions':'查询地域','ecs:DescribeZones':'查询可用区','ecs:DescribeInstanceTypes':'查询实例规格','ecs:DescribeAvailableResource':'查询可用资源',
  'ecs:DescribeInstanceTypeFamilies':'查询规格族','ecs:DescribePrice':'查询价格','ecs:DescribeImages':'查询镜像','ecs:DescribeSecurityGroups':'查询安全组','ecs:DescribeNetworkInterfaces':'查询弹性网卡',
  'ecs:DescribeKeyPairs':'查询密钥对','ecs:DescribeLaunchTemplates':'查询启动模板','vpc:DescribeVpcs':'查询专有网络','vpc:DescribeVSwitches':'查询交换机',
  'vpc:DescribeVpcAttribute':'查询专有网络属性','vpc:DescribeVSwitchAttributes':'查询交换机属性','vpc:DescribeZones':'查询网络可用区',
  'ess:DescribeScalingGroups':'查看伸缩组','ess:EnableScalingGroup':'启用伸缩组','ess:DisableScalingGroup':'停用伸缩组','ess:ModifyScalingGroup':'修改伸缩组'
 });
 const values=v=>v==null?[]:[v].flat();
 const sgRules=['AuthorizeSecurityGroup','AuthorizeSecurityGroupEgress','RevokeSecurityGroup','RevokeSecurityGroupEgress','ModifySecurityGroupRule','ModifySecurityGroupEgressRule'];
 const eniRead='ecs:DescribeNetworkInterfaces';
 const sgReads=['ecs:DescribeSecurityGroups',eniRead];
 const eniNotice='可查询所有项目的网卡、内网 IP 和安全组关联';
 const sgBind=['JoinSecurityGroup','LeaveSecurityGroup'];
 const bindActions=sgBind.map(a=>'ecs:'+a);
 const leaveOnly=['ecs:LeaveSecurityGroup'];
 const consoleBind=[...bindActions,'ecs:ModifyInstanceAttribute'];
 const bindingTarget=s=>s?.Effect==='Allow'&&[leaveOnly,bindActions,consoleBind].some(ops=>statementKey(s.Action)===statementKey(ops))&&
  typeof s.Resource==='string'&&/^acs:ecs:(?:[a-z0-9-]+|\*):\d+:securitygroup\/\*$/.test(s.Resource)&&
  Object.keys(s.Condition||{}).every(k=>k==='DateLessThan');
 const sgOps=['DescribeSecurityGroupAttribute','CreateSecurityGroup',...sgRules,...sgBind,'ModifyInstanceAttribute','DeleteSecurityGroup'];
 const ecsOps={DescribeSecurityGroupAttribute:'查看安全组规则',CreateSecurityGroup:'创建安全组',DeleteSecurityGroup:'删除安全组',ModifyInstanceAttribute:'修改实例属性（含安全组换绑）',JoinSecurityGroup:'加入安全组',LeaveSecurityGroup:'移出安全组',
  AuthorizeSecurityGroup:'添加入方向规则',AuthorizeSecurityGroupEgress:'添加出方向规则',RevokeSecurityGroup:'删除入方向规则',RevokeSecurityGroupEgress:'删除出方向规则',ModifySecurityGroupRule:'修改入方向规则',ModifySecurityGroupEgressRule:'修改出方向规则',DescribeInstances:'查看实例',StartInstance:'启动',StopInstance:'停止',RebootInstance:'重启',DeleteInstance:'释放实例',RunInstances:'批量创建实例',CreateInstance:'创建实例',CreateImage:'制作镜像',DeleteImage:'删除镜像',AttachDisk:'挂载云盘',DetachDisk:'卸载云盘',ModifySecurityGroupAttribute:'修改安全组名称和描述'};
 const ecsTypes={
  instance:['实例管理',['DescribeInstances','StartInstance','StopInstance','RebootInstance','DeleteInstance']],
  create:['创建服务器',['RunInstances','CreateInstance']],make:['制作镜像',['CreateImage']],
  image:['删除自定义镜像',['DeleteImage']],disk:['云盘挂载与卸载',['AttachDisk','DetachDisk']],
  sg:['安全组管理',sgOps],
  securitygroup:['修改安全组属性',['ModifySecurityGroupAttribute']]
 };
 const ecsNames={instance:'实例',disk:'云盘',snapshot:'快照',image:'自定义镜像',securitygroup:'安全组',vpc:'专有网络',type:'实例规格'};
 const imageSources={System:'系统镜像',Custom:'自定义镜像',Marketplace:'云市场镜像'};
 const ecsOptions=items=>items.map(x=>'<option value="'+escapeHtml(x.id)+'">'+escapeHtml(x.name&&x.name!==x.id?x.name+' ('+x.id+')':x.id)+'</option>').join('');
 const ecsChecks=(ops,selected=[])=>'<div class="ecs-checks">'+ops.map(op=>'<label><input type="checkbox" data-ecs-op value="ecs:'+op+'" '+(selected.includes('ecs:'+op)?'checked':'')+'>'+ecsOps[op]+'</label>').join('')+'</div>';
 const ecsList=(kind,region='')=>api('/api/ram/ecs-resources?kind='+kind+'&region='+encodeURIComponent(region));
 function ecsLabel(s){
  const match=Object.entries(ecsTypes).find(([,v])=>values(s?.Action).length&&values(s.Action).every(a=>v[1].includes(String(a).replace(/^ecs:/,''))&&String(a).startsWith('ecs:')));
  if(!match||!values(s.Resource).length||s.NotAction||s.NotResource)return '';
  const [kind,[title]]=match,eq=s.Condition?.StringEquals||{};
  const tags=Object.keys(eq).filter(k=>k.startsWith('acs:ResourceTag/')||k.startsWith('acs:RequestTag/'));
  const resources=values(s.Resource),ids=resources.map(x=>String(x).split('/').at(-1));
  const region=String(resources[0]).split(':')[2]||String(values(eq['vpc:VPC']||s.Condition?.StringLike?.['vpc:VPC'])[0]).split(':')[2];
  if(tags.length)return (kind==='instance'&&ids[0]!=='*'?(ids.length===1?'实例 '+ids[0]:'指定 '+ids.length+' 台实例'):title)+(region&&region!=='*'?' · '+region:'')+' / '+tags.map(tag=>tag.split('/').slice(1).join('/')+' = '+values(eq[tag]).join('、')).join(' + ');
  if(kind==='create')return title+' / '+(values(eq['ecs:InstanceType']).join('、')||String(values(eq['vpc:VPC'])[0]).split(':')[2]||(s.Condition?'条件授权':'未设置条件'));
  if(kind==='instance'&&resources.some(r=>r!=='*'&&!/^acs:ecs:[^:]+:[^:]+:instance\/(?:\*|i-[a-zA-Z0-9_-]+)$/.test(r)))return '';
  if(kind==='instance')return ids.length>1?'指定 '+ids.length+' 台实例':ids[0]==='*'?(region&&region!=='*'?region+' 全部实例':'全部实例'):'实例 '+ids[0];
  return title+' / '+(kind==='make'?ids.filter(id=>id!=='*').join('、'):ids.join('、'));
 }
 function ecsResource(r){
  const m=String(r).match(/^acs:ecs:([^:]+):([^:]+):([a-z]+)\/(.+)$/);
  return m&&Object.hasOwn(ecsNames,m[3])?(m[1]==='*'?'全部地域':m[1])+' / '+ecsNames[m[3]]+' '+(m[4]==='*'?'全部':m[4])+' / 账号 '+m[2]:r==='*'?'全部资源':String(r).replace(/^acs:oss:\*:\*:/,'oss://');
 }
 function ecsCondition(k,op,v){
  if(k==='vpc:VPC'&&op==='StringLike')return '专有网络范围 '+values(v).join('、');
  if(op!=='StringEquals')return '';
  const vs=values(v);
  if(k.startsWith('acs:ResourceTag/'))return '已有资源标签 '+k.slice(16)+' = '+vs.join('、');
  if(k.startsWith('acs:RequestTag/'))return '请求必须携带标签 '+k.slice(15)+' = '+vs.join('、');
  if(k==='vpc:VPC')return '专有网络 '+vs.map(x=>String(x).split(':').slice(2).join(' / ')).join('、');
  if(k==='ecs:InstanceType')return '实例规格 '+vs.join('、');
  if(k==='ecs:ImageSource')return '镜像来源 '+vs.map(x=>Object.hasOwn(imageSources,x)?imageSources[x]:x).join('、');
  return '';
 }
 function groupTag(g){
  if(g?.instanceTag)return g.instanceTag;
  const root=ossRequests.find(x=>x.id===g?.root);
  const batch=g?.deliveryBatch||root?.deliveryBatch||g?.batch;
  return batch?'delivery-'+batch.toLowerCase():'project-'+(g?.root||'pending');
 }
 function groupTags(g){
  return [groupTag(g),...(state.tagRequests||[]).filter(r=>r.root===g?.root&&r.status==='已批准').flatMap(r=>r.tags)];
 }
 function tagInfo(value){
  return '<div class="instance-scope"><strong>实例归属标签</strong>'+values(value).map(v=>'<code>SafeProject = '+escapeHtml(v==='project-pending'?'提交时自动生成':v)+'</code>').join('')+'</div>';
 }
 function tagEditor(node,initial={},onChange=()=>{}){
  const rows=node.querySelector('[data-tag-rows]');
  function add(key='',vals=[]){
   const line=document.createElement('div');
   line.className='ecs-top';
   line.innerHTML='<label>标签键<input data-tag-key maxlength="128" placeholder="标签键"></label><label>标签值<input data-tag-value placeholder="多个值用顿号分隔"></label><button type="button" class="secondary">删除</button>';
   line.querySelector('[data-tag-key]').value=key;
   line.querySelector('[data-tag-value]').value=vals.join('、');
   line.querySelector('button').onclick=()=>{line.remove();onChange()};
   rows.append(line);
  }
  for(const pair of Object.entries(initial))add(...pair);
  node.querySelector('[data-add-tag]').onclick=()=>add();
  rows.oninput=onChange;
  return ()=>{
   const tags=Object.create(null);
   for(const line of rows.children){
    const key=line.querySelector('[data-tag-key]').value.trim(),raw=line.querySelector('[data-tag-value]').value.trim();
    if(!key&&!raw)continue;
    const vs=raw.split(/[,，、]/).map(s=>s.trim());
    if(![key,...vs].every(v=>/^[\p{L}0-9_.-]{1,128}$/u.test(v))||/^aliyun/i.test(key))throw Error('请完整填写标签键和值，可用中文、字母、数字、点、横线或下划线。清空整行可取消。');
    tags[key]=[...new Set([...(tags[key]||[]),...vs])];
   }
   if(Object.keys(tags).length>20)throw Error('最多设置 20 个标签键。');
   return tags;
  };
 }
 const tagFields=(title,showHelp=true)=>'<section class="scope-choice" data-tag-editor><div class="between"><strong>'+title+'（可选）</strong><button type="button" data-add-tag class="secondary">添加标签</button></div><div data-tag-rows></div>'+(showHelp?'<small>同键多值用顿号隔开，匹配任一值。不同键须同时满足。整行留空取消限制。</small>':'')+'<p role="alert"></p></section>';
 function listFilter(rule){
  if(rule?.Effect!=='Allow'||!values(rule.Action).includes('ecs:DescribeInstances'))return;
  const eq=rule.Condition?.StringEquals;
  if(!eq||!Object.keys(eq).some(k=>k.startsWith('acs:ResourceTag/')))return;
  const query=structuredClone(rule);
  query.Action='ecs:DescribeInstances';
  query.Condition.StringEquals=Object.fromEntries(Object.entries(eq).map(([k,v])=>[k.replace(/^acs:ResourceTag\//,'acs:RequestTag/'),v]));
  return query;
 }
 const tagReads=['tag:ListTagKeys','tag:ListTagValues','ecs:ListTagResources'];
 const withTags=ops=>[...new Set([...ops,...tagReads])];
 const withoutTags=ops=>values(ops).filter(a=>!tagReads.includes(a));
 const listInstances='ecs:DescribeInstances';
 const hasInstanceTags=s=>Object.keys(s?.Condition?.StringEquals||{}).some(k=>/^acs:(Request|Resource)Tag\//.test(k));
 function taggedList(rule){
  const eq=Object.fromEntries(Object.entries(rule.Condition?.StringEquals||{}).filter(([k])=>/^acs:(Resource|Request)Tag\//.test(k)).map(([k,v])=>[k.replace('acs:ResourceTag/','acs:RequestTag/'),v]));
  if(!Object.keys(eq).length)throw Error('按标签查看实例必须填写授权标签，或勾选「查看所有实例」。');
  const Condition={StringEquals:eq};
  if(rule.Condition.DateLessThan)Condition.DateLessThan=rule.Condition.DateLessThan;
  return {Effect:'Allow',Action:listInstances,Resource:'*',Condition};
 }
 const filtered=s=>s?.Action===listInstances&&s.Effect==='Allow'&&s.Resource==='*'&&Object.keys(s.Condition?.StringEquals||{}).some(k=>k.startsWith('acs:RequestTag/'));
 const listsAll=s=>s?.Effect==='Allow'&&s.Resource==='*'&&values(s.Action).includes(listInstances)&&Object.keys(s.Condition||{}).every(k=>k==='DateLessThan');
 const behavior='ecs:ModifyUserBusinessBehavior';
 const releaseOps=['ecs:DeleteInstance','ecs:DeleteInstances','ecs:ModifyInstanceAutoReleaseTime'];
 const releaseRule=(full,enabled)=>({...structuredClone(full),Effect:enabled?'Allow':'Deny',Action:releaseOps});
 const isRelease=(s,full)=>s&&['Deny','Allow'].includes(s.Effect)&&statementKey(s.Action)===statementKey(releaseOps)&&statementKey(s.Resource)===statementKey(full.Resource)&&statementKey(s.Condition)===statementKey(full.Condition);
 const tagWrites=['ecs:TagResources','ecs:UntagResources','ecs:CreateTags','ecs:DeleteTags'];
 const keyPairOps=['ecs:CreateKeyPair','ecs:ImportKeyPair'];
 const imageReads=['ecs:DescribeDisks','ecs:DescribeSnapshots','ecs:DescribeSnapshotBusinessStatus'];
 const workbench='ecs-workbench:LoginECSInstance';
 const agentChat='ecs-workbench:ChatMessages';
 const classicLogin='ecs-workbench:LoginInstance';
 const assetOps=[workbench,classicLogin,'ecs:CreateImage','ecs:CreateSnapshot','ecs:DeleteImage','ecs:DeleteKeyPairs'];
 function assetRules(instance){
  const rule=(Action,kind,create=false)=>{
   const copy=structuredClone(instance);
   copy.Action=Action;
   copy.Resource=instance.Resource.replace(/:instance\/\*$/,':'+kind+'/*');
   if(create)copy.Condition.StringEquals=Object.fromEntries(Object.entries(copy.Condition.StringEquals).map(([k,v])=>[k.replace(/^acs:ResourceTag\//,'acs:RequestTag/'),v]));
   return copy;
  };
  return [rule('ecs:CreateImage','instance'),rule('ecs:CreateImage','image',true),
   rule('ecs:CreateSnapshot','disk'),rule('ecs:CreateSnapshot','snapshot',true),
   rule('ecs:DeleteImage','image'),rule('ecs:DeleteKeyPairs','keypair'),rule(workbench,'instance'),
   {...instance,Action:classicLogin,Resource:instance.Resource.replace('acs:ecs:','acs:ecs-workbench:').replace(':instance/',':workbench/')}];
 }
 const fullDenials=[...tagWrites,'ecs:DeleteKeyPairs','ecs:AttachKeyPair','ecs:DetachKeyPair'];
 const managedDenials=fullDenials.filter(a=>a!=='ecs:DeleteKeyPairs');
 const creationOps=() =>[...state.creationReads,behavior];
 const fullOps=()=>[...new Set([...creationOps(),...state.viewReads,...imageReads])];
 const fullRule=s=>s?.Effect==='Allow'&&s.Action==='ecs:*'&&Object.keys(s.Condition?.StringEquals||{}).some(k=>k.startsWith('acs:ResourceTag/'));
 const fullBundle=rows=>(rows.length===5||(rows.length===6||[12,13,14].includes(rows.length)&&typeof rows[3]?.Resource==='string'&&fullRule(rows[3])&&statementKey(rows.slice(6))===statementKey(assetRules(rows[3]).slice(0,rows.length-6)))&&isRelease(rows[5],rows[3]))&&fullRule(rows[3])&&rows[4]?.Effect==='Deny'&&rows[4].Resource==='*'&&
  [tagWrites,fullDenials,managedDenials].some(ops=>statementKey(rows[4].Action)===statementKey(ops))&&statementKey(withoutTags(rows[0].Action).filter(a=>a!==agentChat&&!keyPairOps.includes(a)&&!imageReads.includes(a)))===statementKey(fullOps().filter(a=>!keyPairOps.includes(a)&&!imageReads.includes(a)))&&
  rows[1].Effect==='Allow'&&statementKey(rows[1].Action)===statementKey(['ecs:RunInstances','ecs:CreateInstance'])&&
  rows[2].Effect==='Allow'&&rows[2].Action==='ecs:DescribeInstances';
 function scopedRule(s,tags,full=false){
  if(!Object.keys(tags).length||s.Effect!=='Allow'||bindingTarget(s))return s;
  const actions=values(s.Action);
  if(actions.every(a=>a===listInstances&&listsAll(s)||a===agentChat||a===eniRead||imageReads.includes(a)||a===behavior||tagReads.includes(a)||state.creationReads.includes(a)||state.viewReads.includes(a)))return s;
  const asset=actions.length===1&&assetOps.includes(actions[0]);
  const create=asset&&actions[0].startsWith('ecs:Create')&&/:(image|snapshot)\/\*$/.test(s.Resource)||actions.every(a=>['ecs:RunInstances','ecs:CreateInstance','ecs:CreateSecurityGroup',...keyPairOps].includes(a));
  if(!asset&&!create&&!full&&!actions.every(a=>sgOps.includes(a.slice(4))&&a.startsWith('ecs:'))&&!fullRule(s)&&statementKey(actions)!==statementKey(releaseOps)&&!actions.every(a=>/^ecs:(DescribeInstances|DescribeInstanceStatus|DescribeInstanceMonitorData|StartInstances?|StopInstances?|RebootInstances?|DeleteInstances?)$/.test(a)))
   throw Error('无法按实例标签限制 '+actions.join('、')+'，请分开申请。管理员和全权策略不能叠加标签。');
  const row=structuredClone(s),eq=(row.Condition??={}).StringEquals??={};
  for(const [key,list] of Object.entries(tags)){
   const request=create||actions.every(a=>a==='ecs:DescribeInstances')&&(s.Resource==='*'||Object.keys(eq).some(k=>k.startsWith('acs:RequestTag/')));
   const k=(request?'acs:RequestTag/':'acs:ResourceTag/')+key;
   const selected=eq[k]===undefined?list:values(eq[k]).filter(v=>list.includes(v));
   if(!selected.length)throw Error('申请与卡片的 '+key+' 标签没有交集，请调整范围。');
   eq[k]=selected.length===1?selected[0]:selected;
  }
  return row;
 }
 function tagForm(g,request){
  const review=request?.status==='待审批',esc=escapeHtml;
  openDialog(request?'实例归属标签审批':'申请实例归属标签','<h3>'+esc(request?.project||g.name)+'</h3>'+
   (request?'<p>申请人　'+esc(nameOf(request.applicant))+'　'+esc(request.created)+'</p>'+tagInfo(request.tags)+'<p>用途　'+esc(request.reason)+'</p>':tagInfo(groupTags(g)))+
   '<p class="muted">标签键固定为 SafeProject。匹配任一获批值即可。新增标签不会自动扩大现有授权。</p>'+
   (request&&!review?'<p>'+esc(request.status+' · '+(request.by||'')+' '+(request.note||''))+'</p>':
   '<form class="rule" id="tag-form">'+(review?'':'<label>申请标签值，每行一个，可填已有实例的标签值<textarea name="tags" required rows="4" placeholder="每行填写一个标签值"></textarea></label>')+
    ramFooter(review,review).replace(' disabled','').replace('确认并下发','批准标签')+'</form>'));
  const f=dialog.querySelector('#tag-form');
  if(!f)return;
  f.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   const reason=f.elements.reason.value.trim(),error=f.querySelector('.form-result');
   if(!reason)return error.textContent='请填写申请原因或处理意见。';
   if(request)return send('tagReview',{id:request.id,note:reason,approve:e.submitter?.value!=='reject'},f);
   const tags=f.elements.tags.value.split(/\r?\n/).map(v=>v.trim()).filter(Boolean);
   if(!tags.length||new Set(tags).size!==tags.length||tags.some(v=>groupTags(g).includes(v)))return error.textContent='请填写未重复的新增标签值。';
   send('tag',{root:g.root,tags,reason},f);
  };
 }
 app.addEventListener('click',e=>{
  const id=e.target.closest('[data-tag-review]')?.dataset.tagReview;
  if(id)tagForm(null,state.tagRequests.find(r=>r.id===Number(id)));
 });
 function ecsBuilder(add,account,scope,application){
  const groupLink=account?'<button type="button" class="secondary" data-resource-group>按动态资源组单独授权</button>':'';
  const addButton='<button class="primary" disabled>添加权限卡片</button>';
  openDialog('按标签管理 ECS 实例','<form class="ecs-form" data-ecs-builder>'+
   '<div class="ecs-top"><label>操作类别<select data-ecs-kind>'+Object.entries(ecsTypes).filter(([id])=>id!=='create'&&(!state.corporate||id==='instance'||id==='sg')).map(([id,[name]])=>'<option value="'+id+'">'+name+'</option>').join('')+'</select></label>'+
   '<label>地域<select data-ecs-region><option value="">全部地域</option></select></label></div>'+
   '<div data-ecs-actions></div><div data-ecs-body></div><p role="alert" class="form-result"></p>'+
   (employeeAccess()?groupLink+accessActions(addButton):'<div class="between">'+groupLink+addButton+'</div>')+'</form>',{wide:true});
  const f=dialog.querySelector('[data-ecs-builder]'),q=s=>f.querySelector(s);
  const kind=q('[data-ecs-kind]'),region=q('[data-ecs-region]'),body=q('[data-ecs-body]'),error=q('.form-result'),submit=q('.primary');
  let owner,revision=0;
  if(account)q('[data-resource-group]').onclick=()=>resourceGroups(account,scope);
  const picker=key=>'<section class="ecs-picker" data-kind="'+key+'"><div class="between"><strong>选择'+ecsNames[key]+'</strong><small></small></div>'+
   '<input type="search" aria-label="搜索'+ecsNames[key]+'" placeholder="搜索名称或 ID"><div class="ecs-list">正在加载…</div></section>';
  const tagBox=document.createElement('div');
  tagBox.innerHTML=tagFields('本卡片标签',false);
  body.before(tagBox);
  const readTags=tagEditor(tagBox.firstElementChild);
  const creating=()=>q('[data-create-instance]')?.checked||q('[data-full-ecs]')?.checked;
  async function show(){
   const rev=++revision,k=creating()?'create':kind.value,reg=region.value;
   submit.disabled=true;error.textContent='';body.replaceChildren();
   const mode=q('[data-ecs-mode]')?.value;
   if(k==='sg'){
    tagBox.hidden=false;
    body.innerHTML=(scope?tagInfo(scope):'')+'<p>必须指定安全组标签。允许列出安全组，规则详情按标签授权。绑定还需实例侧授权，已获批的不同标签可交叉使用。</p>';
    submit.disabled=!owner;
    return;
   }
   if(!reg&&k!=='create'&&(k!=='instance'||mode==='ids')){error.textContent='指定具体资源时请先选择地域。';return}
   if(!owner&&k!=='create')return;
   tagBox.hidden=!['instance','create'].includes(k);
   body.innerHTML=(!tagBox.hidden&&scope?tagInfo(scope):'')+
    (k==='instance'?(mode==='ids'?picker('instance'):''):
    k==='create'?'<p>默认不限网络、可用区、实例规格、付费类型和镜像来源。设置标签后创建时必须携带指定标签。额外标签键未受这条策略限制。</p>'+
     '<small>可查询密钥对。指定标签后附带创建和导入密钥对权限，必须填写授权标签。未指定标签时不附带。包含网络、镜像、价格等查询及用户级默认设置写入（含抢占式协议确认，不受标签限制）。不会授权新建网络。</small>'+
     '<details><summary>可选限制</summary>'+(reg?picker('vpc'):'<p>如需指定 VPC，请先选择地域。可用区在购买页选择。</p>')+picker('type')+
     '<label>镜像来源<select data-image-source><option value="">全部来源</option>'+ecsOptions(Object.entries(imageSources).map(([id,name])=>({id,name})))+'</select></label></details>':
    k==='make'?picker(mode)+'<small>仅选择一种来源，同时包含本地域创建新镜像所需的镜像资源。</small>':
    k==='disk'?picker('instance')+picker('disk'):picker(k));
   try{
    const loads=[...body.querySelectorAll('.ecs-picker')].map(async node=>{
     const res=await ecsList(node.dataset.kind,reg);
     if(rev!==revision)return;
     if(owner&&res.account!==owner)throw Error('账号已变化，请重新打开表单。');
     const list=node.querySelector('.ecs-list'),search=node.querySelector('input');
     if(node.dataset.kind==='instance'&&scope&&state.corporate)res.items=res.items.filter(x=>values(scope).includes(x.projectTag));
     list.innerHTML=res.items.map(x=>'<label><input type="checkbox" value="'+escapeHtml(x.id)+'"><span>'+escapeHtml(x.name||x.id)+(x.name?'<small>'+escapeHtml(x.id)+'</small>':'')+'</span>'+(x.ip?'<small>'+escapeHtml(x.ip)+'</small>':'')+'</label>').join('')||'<small>此地域暂无可选'+ecsNames[node.dataset.kind]+'</small>';
     const update=()=>{
      const term=search.value.toLowerCase().trim();
      let visible=0;
      for(const row of list.querySelectorAll('label')){row.hidden=!row.textContent.toLowerCase().includes(term);if(!row.hidden)visible++}
      node.querySelector('small').textContent='匹配 '+visible+'，已选 '+list.querySelectorAll(':checked').length;
     };
     search.oninput=list.onchange=update;update();
    }).map((job,i)=>job.catch(err=>{
     if(k!=='create')throw err;
     if(rev===revision){
      const node=body.querySelectorAll('.ecs-picker')[i];
      node.querySelector('.ecs-list').textContent=err.message;
      error.textContent+=ecsNames[node.dataset.kind]+'列表加载失败。继续添加将不限该项，请重新选择地域重试。';
     }
    }));
    await Promise.all(loads);
    if(rev===revision)submit.disabled=!owner;
   }catch(e){if(rev===revision)error.textContent='读取资源失败，请重新选择地域。'+e.message}
  }
  function change(){
   const k=kind.value,options=k==='instance'?[['all','范围内全部实例'],['ids','指定实例']]:k==='make'?[['instance','来源实例'],['snapshot','来源快照']]:[];
   q('[data-ecs-actions]').innerHTML=ecsChecks(k==='instance'?ecsTypes.instance[1].slice(1):ecsTypes[k][1])+(options.length?'<label>资源范围<select data-ecs-mode>'+options.map(([id,label])=>'<option value="'+id+'">'+label+'</option>').join('')+'</select></label>':'');
   if(k==='sg'){
    q('[data-ecs-actions]').innerHTML='<div class="ecs-checks"><label><input type="checkbox" checked disabled> 查看规则</label><label><input type="checkbox" data-sg-create> 创建安全组</label><label><input type="checkbox" data-sg-bind> 允许绑定</label><label><input type="checkbox" data-sg-rules> 管理出入方向规则</label><label><input type="checkbox" data-sg-delete> 删除安全组</label></div>';
   }
   if(options.length)q('[data-ecs-mode]').onchange=show;
   if(k==='instance'){
    const checks=q('.ecs-checks'),mode=q('[data-ecs-mode]');
    checks.insertAdjacentHTML('afterbegin','<label><input type="checkbox" data-view-all> 查看所有实例（密钥对管理页需要，含跨项目 IP）</label>');
    checks.insertAdjacentHTML('beforeend','<label><input type="checkbox" data-create-instance> 创建（含批量）</label>');
    const fullHint=hint('在授权标签范围内，可创建、启停和远程登录实例，重置密码，制作镜像和快照，删除自定义镜像，管理安全组及规则，创建、导入和删除密钥对。实例可换绑任意兼容安全组。释放实例需单独勾选。');
    checks.insertAdjacentHTML('beforebegin','<div class="scope-title ecs-full"><label><input type="checkbox" data-full-ecs> <span>标签范围内完整管理<span>（不含释放）</span></span></label>'+fullHint+'</div>'+
     '<p hidden data-full-help class="warning">登录须匹配实例标签，连接入口无法识别标签时将拒绝访问。Agent 对话为账号级操作，不额外授予登录权限。包含 Workbench 远程连接、创建和支持标签鉴权的 ECS 管理操作，可重置密码。释放实例需单独勾选，包含单台、批量和定时释放。未勾选时，同范围内其他授权也不能释放。允许查询全账号云盘、快照列表和快照服务开通状态。允许从同标签实例制作镜像，源云盘也须匹配，创建镜像和快照须带授权标签。可删除同标签镜像、密钥对、安全组。禁止修改 ECS 标签及变更已有实例密钥对绑定，对此身份的其他组授权也生效。</p>');
    const full=q('[data-full-ecs]'),create=q('[data-create-instance]');
    const sync=()=>{
     for(const box of checks.querySelectorAll('input'))box.disabled=full.checked&&!box.matches('[data-view-all]')&&box.value!=='ecs:DeleteInstance';
     q('[data-full-help]').hidden=!full.checked;
     mode.disabled=creating();
     show();
    };
    mode.onchange=()=>{
     full.disabled=create.disabled=mode.value==='ids';
     show();
    };
    full.onchange=create.onchange=sync;
   }
   show();
  }
  kind.onchange=change;region.onchange=show;change();
  ecsList('region').then(res=>{
   owner=res.account;
   region.innerHTML='<option value="">全部地域</option>'+ecsOptions(res.items);
   show();
  }).catch(e=>{error.textContent='地域列表读取失败，无法指定地域。'+e.message});
  f.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   if(submit.disabled)return;
   try{
    const full=q('[data-full-ecs]')?.checked,k=creating()?'create':kind.value,reg=region.value,mode=q('[data-ecs-mode]')?.value;
    const selectedActions=full?[]:selectedOps(f);
    const actions=k==='create'?['ecs:RunInstances','ecs:CreateInstance']:selectedActions;
    if(!actions.length&&k!=='instance'&&k!=='sg')throw Error('请勾选操作权限。');
    const ids=t=>{
     const arr=[...body.querySelectorAll('[data-kind="'+t+'"] :checked')].map(x=>x.value);
     if(!arr.length&&k!=='create')throw Error('请选择'+ecsNames[t]+'。');
     if(arr.some(x=>!/^[a-zA-Z0-9._-]+$/.test(x)))throw Error('无效的资源 ID。');
     return arr;
    };
    const arn=(t,id)=>'acs:ecs:'+(reg||'*')+':'+owner+':'+t+'/'+id;
    const selected=t=>ids(t).map(id=>arn(t,id));
    const local=readTags?.()||{};
    const all=q('[data-view-all]')?.checked;
    if((k==='create'||k==='instance'&&mode!=='ids'&&(!all||actions.length))&&!scope&&!Object.keys(local).length&&!Object.keys(application()).length)
     local.SafeProject=['ecs-'+crypto.randomUUID()];
    const security=(manage,instances)=>{
     const independent=k==='sg';
     const enabled=op=>independent?q('[data-sg-'+op+']').checked:manage;
     const scoped=(ops,Resource)=>[local,scope?{SafeProject:values(scope)}:{},application()].reduce(
      (s,tags)=>scopedRule(s,tags),{Effect:'Allow',Action:ops.map(op=>'ecs:'+op),Resource});
     const ops=['DescribeSecurityGroupAttribute'];
     if(enabled('rules'))ops.push(...sgRules);
     if(independent&&enabled('bind'))ops.push(...sgBind);
     if(full||independent&&enabled('delete'))ops.push('DeleteSecurityGroup');
     const details=scoped(ops,arn('securitygroup','*'));
     if(!hasInstanceTags(details)){
      if(independent)throw Error('请先填写安全组标签。');
      return [];
     }
     const rows=[{Effect:'Allow',Action:manage?[...sgReads]:sgReads[0],Resource:'*'},details];
     if(enabled('create'))rows.push(scoped(['CreateSecurityGroup'],[arn('securitygroup','*'),'acs:vpc:'+(reg||'*')+':'+owner+':vpc/*']));
     if(manage&&instances)rows.push(scoped(sgBind,instances),{Effect:'Allow',Action:full?[...consoleBind]:[...bindActions],Resource:details.Resource});
     rows.push({Effect:'Deny',Action:[...tagWrites,'tag:TagResources','tag:UntagResources'],Resource:'*'});
     return [{rows}];
    };
    if(k==='sg'){add(...security(false));returnDialog();return}
    const visibility=()=>{
     if(all)return {Effect:'Allow',Action:listInstances,Resource:'*'};
     let base={Effect:'Allow',Action:listInstances,Resource:'*',Condition:{StringEquals:{}}};
     for(const tags of [local,scope?{SafeProject:values(scope)}:{}])base=scopedRule(base,tags);
     if(!hasInstanceTags(base))base=scopedRule(base,application());
     return taggedList(base);
    };
    if(k==='instance'&&!actions.length){
     if(!state.viewReads.length)throw Error('请刷新工作台获取辅助查询权限。');
     add({rows:[{Effect:'Allow',Action:withTags(state.viewReads),Resource:'*'},visibility()]},...security(false));
     returnDialog();return;
    }
    const resource=k==='create'?'*':k==='make'?[arn('image','*'),...selected(mode)]:
     k==='disk'?[...selected('instance'),...selected('disk')]:k==='instance'&&mode!=='ids'?[arn('instance','*')]:selected(k);
    const row={Effect:'Allow',Action:actions,Resource:resource};
    if(k==='create'){
     const eq={},networks=ids('vpc'),types=ids('type'),source=q('[data-image-source]').value;
     if(networks.length)eq['vpc:VPC']=networks.map(id=>'acs:vpc:'+reg+':'+owner+':vpc/'+id);
     if(types.length)eq['ecs:InstanceType']=types;
     if(source)eq['ecs:ImageSource']=source;
     if(Object.keys(eq).length)row.Condition={StringEquals:eq};
     if(reg&&!networks.length)(row.Condition??={}).StringLike={'vpc:VPC':'acs:vpc:'+reg+':'+owner+':vpc/*'};
    }
    if(k==='create'||k==='instance'){
     if(!state.creationReads.length||!state.viewReads.length)throw Error('请刷新工作台获取辅助查询权限。');
     const restrict=s=>{
      const rule=scopedRule(scopedRule(s,local,full),scope?{SafeProject:values(scope)}:{},full);
      return all||hasInstanceTags(rule)?rule:scopedRule(rule,application(),full);
     };
     const aux=ops=>({Effect:'Allow',Action:Array.isArray(ops)?withTags(ops):ops,Resource:'*'});
     const grants=[];
     if(full){
      const tags=application();
      const existing=scopedRule(restrict({Effect:'Allow',Action:'ecs:*',Resource:arn('instance','*')}),tags,true);
      if(!fullRule(existing))throw Error('完整管理必须指定已有资源标签。');
      const query=visibility();
      const release=q('[value="ecs:DeleteInstance"]').checked;
      grants.push({rows:[aux([...fullOps(),agentChat]),scopedRule(restrict(row),tags),query,existing,{Effect:'Deny',Action:managedDenials,Resource:'*'},releaseRule(existing,release),...assetRules(existing)]});
     }else{
      const reads=ops=>all?[aux([...ops,listInstances])]:[aux(ops),visibility()];
      if(selectedActions.length){
       grants.push({rows:[...reads(state.viewReads),restrict({Effect:'Allow',Action:selectedActions,Resource:k==='create'?[arn('instance','*')]:resource})]});
      }
      if(k==='create')grants.push({rows:[...reads(creationOps()),restrict(row)]});
     }
     for(const c of grants)for(const s of c.rows)scopedRule(s,application());
     grants.push(...security(true,k==='create'?[arn('instance','*')]:resource));
     if(k==='create'){
      const keyRule=scopedRule(restrict({Effect:'Allow',Action:[...keyPairOps],Resource:arn('keypair','*')}),application());
      if(hasInstanceTags(keyRule))grants.push({rows:[keyRule]});
     }
     add(...grants);
    }else add({rows:[row]});
    returnDialog();
   }catch(err){error.textContent=err.message}
  };
 }

 const selectedOps=f=>[...f.querySelectorAll('[data-ecs-op]:checked')].map(x=>x.value);
 const groupActions=ops=>ops.map(op=>actionName(op)).join('、')||'撤销本平台在该资源组的实例权限';
 function groupDiff(f,previous,resource,condition){
  const panel=f.querySelector('[data-policy-diff]');
  const doc=actions=>({Version:'1',Statement:actions.length?[{Effect:'Allow',Action:actions,Resource:resource,Condition:condition}]:[]});
  const ops=f.querySelector('.ecs-checks');
  const details=panel.closest('details');
  if(!ops){details.hidden=true;return}
  ops.onchange=()=>{
   const draft=doc(selectedOps(f));
   policyDiff(panel,doc(previous),draft);
   details.hidden=!draft.Statement.length&&!previous.length;
   if(!panel.childElementCount)panel.innerHTML='<pre>'+escapeHtml(JSON.stringify(draft,null,2))+'</pre>';
  };
  ops.onchange();
 }
 async function resourceGroups(target,scope,replace=false){
  const esc=escapeHtml;
  openDialog('动态资源组授权','<section class="ecs-form" data-rg>读取阿里云资源组及授权…</section>',{wide:true,replace});
  const box=dialog.querySelector('[data-rg]');
  const finish=loadingPolicies();
  try{
   const [{items,account},{versions,policies,registration}]=await Promise.all([state.role==='cto'?{items:[]}:ecsList('group'),api('/api/ram/resource-groups?account='+encodeURIComponent(target))]);
   await prepareAuditCards([{policies}]);
   const current=policies.length?'<div class="grant-grid">'+policies.map(p=>auditTiles(p,items.find(x=>x.id===p.resourceGroup)?.name||'资源组')).join('')+'</div>'+policies.map(auditDifference).join(''):'';
   box.innerHTML=(scope?tagInfo(scope):'')+'<p>仅对指定资源组内的实例生效。资源移入或移出时授权随之变化，其他授权来源保持不变。</p>'+
    (current||'<small>未查到资源组绑定。</small>');
   registerButton(box,registration,()=>resourceGroups(target,scope,true));
   if(state.role!=='developer')return;
   if(!items.length){box.insertAdjacentHTML('beforeend','<p>当前账号没有可选资源组。</p>');return}
   box.insertAdjacentHTML('beforeend','<form class="rule"><label>资源组<select required><option value="">请选择</option>'+ecsOptions(items)+'</select></label><div data-rg-ops></div><details hidden><summary>授权 JSON</summary><div data-policy-diff></div></details>'+ramFooter(false,false)+'</form>');
   const f=box.querySelector('form'),select=f.querySelector('select');
   let prior;
   select.onchange=()=>{
    prior=versions.find(v=>v.resourceGroup===select.value);
    f.querySelector('[data-rg-ops]').innerHTML=select.value?ecsChecks(ecsTypes.instance[1],prior?.permissions)+(prior?.permissions.length?'<small>已勾选上次批准的操作。全部取消后提交将申请撤销。</small>':''):'';
    f.querySelector('.primary').disabled=!select.value;
    groupDiff(f,prior?.permissions||[],'acs:ecs:*:'+account+':instance/*',scope?{StringEquals:{'acs:ResourceTag/SafeProject':values(scope)}}:undefined);
   };
   f.onsubmit=e=>{
    e.preventDefault();e.stopPropagation();
    const permissions=selectedOps(f);
    if(!permissions.length){
     if(!prior?.permissions.length){f.querySelector('.form-result').textContent='请至少勾选一个操作。';return}
     if(!confirm('申请撤销本平台在该资源组的全部实例权限？'))return;
    }
    send('ecsGroup',{target,resourceGroup:select.value,permissions,reason:f.elements.reason.value,prior:prior?.id||0},f);
   };
  }catch(e){box.textContent='未核实资源组授权。'+e.message}finally{finish()}
 }
 function resourceReview(r){
  const esc=escapeHtml,pending=r.status==='待审批';
  const requested=values(r.requestedDocument.Statement[0]?.Action);
  const previous=state.ecsGroups.find(x=>x.id===r.prior);
  openDialog('动态资源组授权 · #'+r.id,'<section class="ecs-form"><h3>'+esc(r.principal)+'</h3><strong>仅限资源组 '+esc(r.resourceGroup)+'</strong>'+
   '<p>'+esc(r.applicant)+' · '+esc(r.reason)+'</p>'+(previous?'<p>上次批准 · '+esc(groupActions(previous.permissions))+'</p>':'')+
   '<p>申请操作 · '+esc(groupActions(requested))+'</p>'+(pending?'':policySummary(r.requestedDocument,'查看申请策略 JSON'))+
   (pending?'<form class="rule">'+ecsChecks(ecsTypes.instance[1],requested)+'<details><summary>授权 JSON</summary><div data-policy-diff></div></details>'+ramFooter(true,true)+'</form>':
    '<p>'+esc([r.status,r.by,r.note,r.at].filter(Boolean).join(' · '))+'</p>'+(r.approvedDocument?'<p>批准操作 · '+esc(groupActions(r.permissions))+'</p>'+policySummary(r.approvedDocument,'查看批准策略 JSON'):''))+'</section>',{wide:true});
  if(!pending)return;
  const f=dialog.querySelector('form');
  groupDiff(f,previous?.permissions||[],r.requestedDocument.Statement[0]?.Resource||previous?.approvedDocument.Statement[0]?.Resource,r.requestedDocument.Statement[0]?.Condition);
  f.querySelector('.primary').disabled=false;
  f.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   const approve=e.submitter?.value==='submit',permissions=selectedOps(f);
   if(approve&&!permissions.length&&!previous?.permissions.length){f.querySelector('.form-result').textContent='请勾选操作或驳回申请。';return}
   send('ecsGroupReview',{id:r.id,approve,note:f.elements.reason.value,permissions},f);
  };
 }
 app.addEventListener('click',e=>{
  const id=e.target.closest('[data-ecs-review]')?.dataset.ecsReview;
  if(id)resourceReview(state.ecsGroups.find(r=>String(r.id)===id));
 });
 function actionName(action){
  if(action===agentChat)return 'Workbench Agent 对话';
  if(action===classicLogin)return 'Workbench 远程连接（LoginInstance）';
  if(action===workbench)return 'Workbench 远程连接';
  if(action==='ecs:ListTagResources')return '查看 ECS 资源绑定的标签';
  if(action==='tag:ListTagKeys')return '查看标签键';
  if(action==='tag:ListTagValues')return '查看标签值';
  if(action==='ecs:ModifyInstanceAutoReleaseTime')return '设置或取消定时释放';
  if(action==='ecs:CreateKeyPair')return '创建密钥对';
  if(action==='ecs:ImportKeyPair')return '导入密钥对公钥';
  if(action==='ecs:DescribeDisks')return '查询云盘';
  if(action==='ecs:DescribeSnapshotBusinessStatus')return '查询快照服务开通状态';
  if(action==='ecs:DescribeSnapshots')return '查询快照';
  if(action==='ecs:CreateSnapshot')return '创建快照';
  if(action==='ecs:DeleteKeyPairs')return '删除密钥对';
  if(action==='ecs:AttachKeyPair')return '绑定已有实例密钥对';
  if(action==='ecs:DetachKeyPair')return '解绑已有实例密钥对';
  if(action===behavior)return '修改用户默认设置（含抢占式协议）';
  if(Object.hasOwn(operations,action))return operations[action];
  const [service,op]=String(action).split(':');
  if(service==='ecs'&&Object.hasOwn(ecsOps,op))return ecsOps[op];
  const verb={'Describe*':'查看详情','List*':'列举资源','Get*':'读取信息','Query*':'查询信息','*':'全部操作'};
  return Object.hasOwn(services,service)&&Object.hasOwn(verb,op)?services[service]+'的'+verb[op]:String(action);
 }
 function conditions(condition){
  const names={'ram:ServiceName':'服务名称','acs:SourceIp':'来源 IP','oss:Prefix':'目录前缀','acs:SecureTransport':'加密传输'};
  const operators={StringEquals:'等于',StringNotEquals:'不等于',StringLike:'匹配',StringNotLike:'不匹配',IpAddress:'属于',NotIpAddress:'不属于',Bool:'为'};
  return Object.entries(condition||{}).flatMap(([op,fields])=>Object.entries(fields||{}).map(([k,v])=>{
   if(op==='DateLessThan'&&k==='acs:CurrentTime'&&typeof v==='string'&&Number.isFinite(Date.parse(v)))
    return '有效期至 '+timelineTimeFormat.format(Date.parse(v))+'（北京时间）';
   const ecs=ecsCondition(k,op,v);if(ecs)return ecs;
   const label=Object.hasOwn(names,k)?names[k]:k;
   const relation=Object.hasOwn(operators,op)?operators[op]:op;
   return label+' '+relation+' '+values(v).join('、');
  }));
 }
 function ruleBreakdown(rows){
  const esc=escapeHtml;
  const field=(name,lines)=>'<div><dt>'+name+'</dt><dd>'+lines.map(x=>'<div>'+esc(x)+'</div>').join('')+'</dd></div>';
  return '<ol class="rule-breakdown">'+rows.map((s,i)=>{
   const effect=s?.Effect==='Allow'?'允许':s?.Effect==='Deny'?'拒绝':'未知效果';
   const actions=values(s?.Action??s?.NotAction),resources=values(s?.Resource??s?.NotResource);
   const scope=resources.map(ecsResource);
   const limits=conditions(s?.Condition);
   return '<li><div class="rule-title"><strong>规则 '+(i+1)+'</strong>'+chip(effect,s?.Effect==='Allow'?'good':'reject')+'</div><dl>'+
    field(s?.NotAction?'排除操作':'操作',actions.length?actions.map(actionName):['未指定，请核对原文'])+
    field(s?.NotResource?'排除资源':'资源范围',scope.length?scope:['未指定，请核对原文'])+
    field('生效条件',limits.length?limits:[s?.Condition?'请核对条件原文':'此规则未设置条件'])+
    '</dl></li>';
  }).join('')+'</ol>';
 }
 function sheet(title,body,cls='',closeLabel='完成'){
  return '<dialog class="access-sheet '+cls+'" aria-label="'+escapeHtml(title)+'"><header class="dialog-header"><h2>'+escapeHtml(title)+'</h2>'+
   '<button type="button" data-sheet-close>'+closeLabel+'</button></header><div class="dialog-content">'+body+'</div></dialog>';
 }
 function expiryLabel(rows){
  const dates=[...new Set(rows.map(s=>s?.Condition?.DateLessThan?.['acs:CurrentTime']||''))];
  if(dates.length>1)return '到期时间按规则区分';
  if(!dates[0])return '未设置到期时间';
  const ms=Date.parse(dates[0]);
  return Number.isFinite(ms)?'到期 '+timelineTimeFormat.format(ms).slice(0,16):'到期时间见规则';
 }
 function ossLabel(path){
  return path==='*/'?'全部桶':path.startsWith('*/')?'全部桶 / '+path.slice(2):path;
 }
 function policyBrief(c,actions,guard){
  const rows=c.rows,effects=new Set(rows.map(s=>s?.Effect));
  const excluded=rows.some(s=>s?.NotAction);
  const effect=effects.has('Deny')?(effects.size===1?'拒绝':'含拒绝规则'):effects.size===1&&effects.has('Allow')?'':'效果待核对';
  const names=[...new Set(actions.map(a=>guard&&a==='oss:PutObject'?'上传':actionName(a)))];
  const sample=effects.size===1&&!excluded?names.slice(0,3).join('、')+(names.length>3?'等':''):'';
  const summary=[effect,excluded?'含排除操作':actions.length+' 项操作',sample].filter(Boolean).join(' · ');
  const resources=[...new Set(rows.flatMap(s=>values(s?.Resource)))];
  const limits=[...new Set(rows.flatMap(s=>conditions(s?.Condition)).filter(t=>!t.startsWith('有效期至 ')))];
  const scope=rows.some(s=>s?.NotResource)?'含排除资源，详见规则':
   c.resourceGroup?'资源组 '+c.resourceGroup:
   c.path?'oss://'+c.path:
   limits.length===1?(rows.length>1?'含条件 · ':'')+limits[0]:
   limits.length>1?limits.length+' 项条件 · '+limits[0]:
   resources.length===1?ecsResource(resources[0]):
   resources.length?resources.length+' 项资源':'资源范围见规则';
  return [summary,guard?guard+' · '+scope:scope];
 }
 function policyTile(c,{key,description,heading,status='',tone='',control='',guard='',source='',extras='',showJson=true}={}){
  const esc=escapeHtml,rows=c.rows;
  const actions=rows.flatMap(s=>values(s?.Action??s?.NotAction)),service=String(actions[0]).split(':')[0];
  const full=fullBundle(rows),all=rows.some(listsAll),sg=securitySize(rows)===rows.length&&rows.length>0;
  const title=heading||(rows.length===1&&statementKey(actions)===statementKey(keyPairOps)&&'SSH 密钥对 · 创建和导入')||(sg&&ecsLabel(rows[1]))||(all&&rows.at(-1).Action===listInstances?'查看所有实例':'')||(full?'标签范围内完整管理 / '+Object.entries(rows[3].Condition.StringEquals).map(([k,v])=>k.slice(16)+' = '+values(v).join('、')).join(' + '):'')||(rows.length>=2&&isCreationRead(rows[0])&&ecsLabel(rows.at(-1)))|| (c.resourceGroup?'资源组 · '+c.resourceGroup:c.aliases?'多项预设规则相同':c.k?(Object.hasOwn(titles,c.k)?titles[c.k]:description||c.k):
   actions.length===1&&actions[0]==='oss:ListBuckets'?'OSS 全部桶名':c.path?'OSS · '+ossLabel(c.path)+(!c.path.startsWith('*/')&&rows.some(s=>values(s.Resource).includes('acs:oss:*:*:'+c.path+'*'))&&/^[^/]+\/$/.test(c.path)?'（整桶）':''):(rows.length===1&&ecsLabel(rows[0]))||(Object.hasOwn(services,service)?services[service]:/^[a-z][\w-]*$/.test(service)?service.toUpperCase()+' ':'')+'自定义权限');
  const deny=rows.some(s=>s?.Effect==='Deny'),limited=rows.some(s=>s?.Condition);
  const expiry=expiryLabel(rows);
  const [summary,scope]=policyBrief(c,actions,guard);
  const detail='<div class="policy-fields">'+extras+'</div><div class="policy-notes">'+
   (source?'<small>'+esc(source)+'</small>':'')+
   (c.purpose?'<small>用途　'+esc(c.purpose)+'</small>':'')+
   (full?'<small>'+(rows.length===5?'旧授权包含释放实例':rows[5].Effect==='Allow'?'已单独授权释放实例':'禁止释放实例')+
    (actions.includes(classicLogin)?'，含 Workbench 双入口标签授权':actions.includes(workbench)?'，仅含 LoginECSInstance':'')+
    (actions.includes(agentChat)?'，含 Agent 对话（账号级）':'')+'，含创建及用户默认设置，禁止改标签</small>':'')+
   (c.k&&title!==c.k?'<small data-preset>'+esc(c.k)+'</small>':'')+
   (!extras.includes('data-expire')?'<small>'+esc(expiry)+'</small>':'')+
   (rows.some(s=>s.Effect==='Allow'&&s.Resource==='*'&&values(s.Action).includes(eniRead))?'<small>'+eniNotice+'（只读查询）</small>':'')+
   (sg?'<small>可列出安全组 · 禁止修改标签</small>':'')+
   (rows.some(bindingTarget)?'<small>'+ (rows.some(s=>bindingTarget(s)&&s.Action.length===1)?'旧授权仅可移出外部组，换绑外部组需重新申请。':
    '标签内实例可加入和移出任意兼容组，不授予外部组规则编辑和删除权限。'+(actions.includes('ecs:ModifyInstanceAttribute')?'支持控制台换绑。':'控制台换绑需另有实例和安全组两侧的授权。'))+'</small>':'')+
   (imageReads.slice(0,2).every(a=>actions.includes(a))?'<small>可查看全账号云盘、快照列表'+(actions.includes('ecs:DescribeSnapshotBusinessStatus')?'和快照服务开通状态':'（旧授权缺少快照状态查询）')+'</small>':'')+
   (full&&rows.length>=12?'<small>按标签创建镜像和快照，可删除同标签镜像、密钥对</small>':'')+
   (rows.some(s=>s.Effect==='Deny'&&values(s.Action).includes('ecs:DeleteKeyPairs'))?'<small>旧策略禁止删除密钥对，会覆盖其他组的允许规则</small>':'')+
   (rows.filter(s=>s.Effect==='Allow'&&values(s.Action).some(a=>keyPairOps.includes(a))).map(s=>{
    const tags=Object.entries(s.Condition?.StringEquals||{}).filter(([k])=>k.startsWith('acs:RequestTag/'));
    return '<small>'+esc(tags.length?'必须携带 '+tags.map(([k,v])=>k.slice(15)+' = '+values(v).join('、')).join(' + '):'旧授权未限制密钥对标签，请移除后重新添加')+'</small>';
   }).join(''))+
   (tagReads.every(a=>actions.includes(a))?'<small>可查看账号标签键和值</small>':'')+
   (all?'<small>可查看全部实例，包括其他项目的 IP</small>':rows.some(filtered)?'<small>仅按授权标签查询实例</small>':'')+
   (deny||limited||guard?'<small class="rule-flags">'+(deny?'<b>含拒绝规则</b>':'')+(limited?'有条件限制':'')+esc(guard)+'</small>':'')+
   '</div>'+(c.aliases?'<p data-preset>'+esc(c.aliases.join('、'))+'</p>':'')+
   (c.resourceGroup?'<p>仅限资源组 '+esc(c.resourceGroup)+' 内的匹配资源。</p>':'')+
   ruleBreakdown(rows)+(showJson?policySummary(rows,'查看规则 JSON'):'');
  return '<article class="grant-tile policy-tile '+tone+'" data-key="'+esc(key||c.k||c.path||'custom')+'">'+
   '<div class="between"><small>'+(status||'预览')+'</small>'+control+'</div>'+
   '<button type="button" class="tile-open" data-rule-view aria-label="查看'+esc(title)+'的 '+rows.length+' 条规则，'+esc(summary+'，'+scope+'，'+expiry)+'">'+
   '<strong title="'+esc(title)+'">'+esc(title)+'</strong><small class="policy-summary" title="'+esc(summary)+'">'+esc(summary)+'</small>'+
   '<small class="policy-scope" title="'+esc(scope)+'">'+esc(scope)+'</small>'+
   '<small>'+esc(expiry)+'</small></button>'+sheet(title,detail,'rule-sheet')+'</article>';
 }
 dialog.addEventListener('click',e=>{
  const b=e.target.closest('button');
  if(b?.matches('[data-sheet-close]'))return b.closest('dialog').close();
  if(e.target.closest('.access-sheet'))return;
  const tile=e.target.closest('.policy-tile');
  if(tile&&(!b||b.hasAttribute('data-rule-view')))tile.querySelector('.rule-sheet').showModal();
 });
 dialog.addEventListener('invalid',e=>{
  const sheet=e.target.closest('.rule-sheet:not([open])');
  if(sheet&&!dialog.querySelector('.access-sheet[open]')){
   sheet.closest('.grant-grid').querySelector('[data-expand-cards][aria-expanded=false]')?.click();
   sheet.showModal();
  }
 },true);
 dialog.addEventListener('keydown',e=>{
  if(e.key==='Enter'&&e.target.matches('.access-sheet input'))e.preventDefault();
 });
 const {ruleKey,indexPolicies,systemLibrary}=policyLibrary(api,statementKey,values);
 function securitySize(rows,i=0){
  const first=rows[i],detail=rows[i+1];
  if(!first||(first.Action!==sgReads[0]&&statementKey(first.Action)!==statementKey(sgReads))||first.Effect!=='Allow'||first.Resource!=='*'||
     detail?.Effect!=='Allow'||!String(detail.Resource).endsWith(':securitygroup/*')||
     !Array.isArray(detail.Action)||detail.Action[0]!=='ecs:DescribeSecurityGroupAttribute'||!hasInstanceTags(detail)||
     !detail.Action.every(a=>sgOps.some(op=>a==='ecs:'+op)))return 0;
  let j=i+2;
  if(rows[j]?.Effect==='Allow'&&statementKey(rows[j].Action)===statementKey(['ecs:CreateSecurityGroup']))j++;
  if(rows[j]?.Effect==='Allow'&&statementKey(rows[j].Action)===statementKey(bindActions)&&hasInstanceTags(rows[j]))j++;
  const taggedEnd=j;
  if(bindingTarget(rows[j])&&rows[j].Resource===detail.Resource&&statementKey(rows[j-1].Action)===statementKey(bindActions))j++;
  const deny=rows[j];
  if(deny?.Effect!=='Deny'||deny.Resource!=='*'||statementKey(deny.Action)!==statementKey([...tagWrites,'tag:TagResources','tag:UntagResources']))return 0;
  const tags=s=>statementKey(Object.fromEntries(Object.entries(s.Condition?.StringEquals||{}).map(([k,v])=>[k.replace('acs:RequestTag/','acs:ResourceTag/'),v])));
  if(rows.slice(i+2,taggedEnd).some(x=>tags(x)!==tags(detail)))return 0;
  return j-i+1;
 }
 function permissionGroups(rows,templates=[],library){
  const pool=[],groups=[];
  for(let i=0;i<rows.length;i++){
   const sgSize=securitySize(rows,i);
   if(sgSize){groups.push({rows:rows.slice(i,i+sgSize),index:i});i+=sgSize-1;continue}
   if(fullRule(rows[i+3])&&fullBundle(rows.slice(i,i+5))){
    const size=[14,13,12,6,5].find(n=>rows.length-i>=n&&fullBundle(rows.slice(i,i+n)));
    groups.push({rows:rows.slice(i,i+size),index:i});i+=size-1;
   }else pool.push({s:rows[i],i,key:ruleKey(rows[i])});
  }
  function takePattern(keys,meta){
   const take=[];
   for(const key of keys){
    const item=pool.find(x=>!take.includes(x)&&x.key===key);
    if(!item)return;
    take.push(item);
   }
   take.sort((a,b)=>a.i-b.i);
   groups.push({...meta,rows:take.map(x=>x.s),index:take[0].i});
   for(const x of take)pool.splice(pool.indexOf(x),1);
  }
  // An explicit selection disambiguates different official names with identical rules.
  for(const [k,pattern] of [...templates].sort(([a,x],[b,y])=>y.length-x.length||a.localeCompare(b))){
   if(pattern.length)takePattern(pattern.map(ruleKey),{k});
  }
  if(library){
   const candidates=[...new Set(pool.map(x=>x.key))].flatMap(key=>library.index.get(key)||[]);
   for(const {keys,names} of candidates.sort((a,b)=>b.keys.length-a.keys.length)){
    takePattern(keys,names.length===1?{k:names[0],inferred:true}:{aliases:names});
   }
  }
  for(const {s,i} of pool){
   if(!s||typeof s!=='object'){groups.push({rows:[s],index:i});continue}
   const last=groups.at(-1);
   if(last?.index===i-2&&last.rows.length===2&&isCreationRead(last.rows[0])&&(statementKey(listFilter(s))===statementKey(last.rows[1])||filtered(last.rows[1])&&ecsLabel(s)&&s.Effect==='Allow'&&hasInstanceTags(s)&&statementKey(taggedList(s))===statementKey(last.rows[1]))){
    last.rows.push(s);continue;
   }
   if(last?.index===i-1&&last.rows.length===1&&isCreationRead(last.rows[0])&&s.Effect==='Allow'&&
      (values(s.Action).some(a=>['ecs:RunInstances','ecs:CreateInstance','ecs:DescribeInstances'].includes(a))||listsAll(last.rows[0])&&ecsLabel(s))){
    last.rows.push(s);continue;
   }
   const arn=Array.isArray(s.Resource)&&s.Resource.length===1?s.Resource[0]:s.Resource;
   const scope=typeof arn==='string'&&arn.match(/^acs:oss:\*:\*:([a-z0-9-]+|\*)(?:\/(.*)\*)?$/);
   const path=scope&&scope[1]+'/'+(scope[2]??String([s.Condition?.StringLike?.['oss:Prefix']||''].flat()[0]||'').replace(/\*$/,''));
   const prior=path&&scope[2]!==undefined&&s.Action&&!s.NotAction&&groups.find(g=>g.path===path&&g.rows.length===1&&values(g.rows[0].Action).includes('oss:ListObjects')&&values(g.rows[0].Action).every(a=>['oss:ListObjects','oss:GetBucketInfo'].includes(a))&&g.index===i-1&&g.rows[0].Effect===s.Effect);
   if(prior)prior.rows.push(s);else groups.push({rows:[s],index:i,path});
  }
  return groups.sort((a,b)=>a.index-b.index);
 }
 // Mirror PolicyDraft.needsNote. Only the bucket and object parts of an OSS ARN describe its scope.
 const riskActions=[
  /[*?]|:(?:Batch)?(?:Delete|Release|Grant|Revoke|Authorize)|^ecs:ModifyInstanceAutoReleaseTime|^sts:AssumeRole/i,
  /^ram:(?:Attach|Detach|PassRole|AddUserToGroup|RemoveUserFromGroup|SetDefaultPolicyVersion|SetSecurityPreference|UpdateAssumeRolePolicy|CreateVirtualMFADevice|(?:Create|Update)(?:User|Group|Role|Policy))/i,
  /:(?:Create|Update|Modify|Change|Set|Reset|Import|Rotate|Attach|Detach|Bind|Unbind|Enable|Disable|Put)(?:AccessKey|LoginProfile|Password|KeyPair|MFADevice|Secret|Credential)/i,
  /^oss:Put(?:BucketPolicy|BucketAcl|ObjectAcl|BucketPublicAccessBlock|BucketOverwriteConfig)/i
 ];
 function needsNote(rule){
  if(rule.Effect!=='Allow')return false;
  const actions=values(rule.Action).map(a=>a.trim());
  if(rule.NotAction||actions.some(a=>riskActions.some(pattern=>pattern.test(a))))return true;
  const listing=actions.some(a=>/^oss:List(Objects|ObjectVersions|MultipartUploads)$/i.test(a));
  const scoped=listing&&['StringLike','StringEquals'].some(op=>{
   const prefixes=values(rule.Condition?.[op]?.['oss:Prefix']);
   return prefixes.length&&prefixes.every(p=>typeof p==='string'&&p.trim()&&!/^[*?]/.test(p));
  });
  const buckets=new Set();
  return values(rule.Resource).some(resource=>{
   const arn=resource.trim();
   if(arn==='*')return true;
   const oss=arn.match(/^acs:oss:[^:]*:[^:]*:([^/]+)(?:\/(.*))?$/i);
   if(!oss)return false;
   buckets.add(oss[1]);
   return buckets.size>1||/[*?]/.test(oss[1])||(oss[2]===undefined?listing&&!scoped:/^[*?]*$/.test(oss[2]));
  });
 }
 async function cardForm(f,box,data,review,field){
  if(f.instanceTag&&!f.querySelector('.instance-scope'))box.insertAdjacentHTML('beforebegin',tagInfo(f.instanceTag));
  const before=review?.before||data.attached||[],requested=review?.requestedPolicies||review?.requested||[];
  const available=new Set(data.available),cache=new Map(),templates=new Map();
  const esc=escapeHtml,fold=s=>s.toLowerCase().replace(/\s/g,'');
  const catalog=data.catalog.filter(p=>available.has(p.key));

  const library=await systemLibrary(catalog);
  function load(k){
   if(library.byName.has(k))return Promise.resolve(library.byName.get(k));
   if(!cache.has(k))cache.set(k,api('/api/ram/policy-document?key='+encodeURIComponent(k)).then(d=>{
    if(d.Version!=='1'||!Array.isArray(d.Statement)||!d.Statement.length)throw Error('无法解析 '+k);
    return d.Statement;
   }).catch(e=>{cache.delete(k);throw e}));
   return cache.get(k);
  }
  const readAll=async keys=>(await Promise.all(keys.map(load))).flat();
  box.textContent='正在解析授权范围…';
  const old=data.groupBase?.Statement||await readAll(before);
  const retained=new Set(f.sharedDelivery?old.map(statementKey):[]);
  if(!data.groupBase)reviewDetails (f,review,old);
  let cards=[],page=0,busy=false;
  const audit=data.auditPanel,origin=new Map();
  if(audit){
   if(data.groupBase){
    // The editor already contains the complete grant. Match its rows to approved parts, not cloud order.
    audit.bindGroup=policies=>{
     const key=data.groupKey;
     const parts=policyParts(policies,key).filter(p=>p.status!=='extra'&&p.approved?.Statement?.length);
     const matches=parts.length&&statementKey(parts.flatMap(p=>p.approved.Statement))===statementKey(old);
     const keys=parts.map(p=>p.key);
     const mapped=matches?parts.flatMap(p=>p.approved.Statement.map(()=>p.key)):[];
     audit.keys=new Set(keys.length?keys:old.length?[key]:[]);
     old.forEach((row,i)=>origin.set(row,mapped[i]||[...audit.keys]));
    };
    audit.bindGroup([]);
   }else{
    for(const key of before)for(const row of await load(key))origin.set(row,key.startsWith('Custom/')?key:'System/'+key);
    audit.keys=new Set(origin.values());
   }
   audit.updateCards=()=>{
    for(const badge of box.querySelectorAll('[data-policy-status]')){
     const keys=[...new Set(cards[badge.dataset.policyStatus].rows.flatMap(row=>origin.get(row)))];
     const statuses=keys.map(key=>audit.bindings?.get(key)?.status||'unknown');
     badge.innerHTML=[...new Set(statuses)].map(auditMark).join(' ');
     badge.title=keys.map(key=>key+' '+(audit.bindings?.get(key)?.version||'')).join(' / ');
    }
   };
   audit.redraw?.();
  }
  const target=review?review.requestedDocument?.Statement||await readAll(requested):old;
  const hints=new Set([...before,...requested,...(data.groupHints||[])]);
  for(const k of before)for(const hint of policyHints(k))hints.add(hint);
  const keys=[...hints].filter(k=>available.has(k));
  for(let i=0;i<keys.length;i+=4)await Promise.all(keys.slice(i,i+4).map(async k=>{
   try{templates.set(k,await load(k))}catch{/* Raw statements remain selectable. */}
  }));
  function id(rows){return JSON.stringify(rows.map(ruleKey).sort())}
  const split=rows=>permissionGroups(rows,templates,library);
  function rebuild(rows){
   const next=split(rows);
   cards=split(old).map(c=>{
    const i=next.findIndex(n=>id(n.rows)===id(c.rows));
    if(i>=0)next.splice(i,1);
    return {...c,removed:i<0};
   }).concat(next.map(c=>({...c,added:true})));
  }
  rebuild(target);
  const shared=f.id==='team-form',notes=new Map();
  const saved=review?.requestedNotes||data.savedNotes||[];
  const noteOf=s=>notes.get(ruleKey(s))||'';
  function cardNote(c){
   if(c.note!=null)return c.note;
   if(!data.readOnly&&c.rows.some(s=>needsNote(s)&&!noteOf(s)))return '';
   return [...new Set(c.rows.map(noteOf).filter(Boolean))].join(' / ');
  }
  function noteEntries(){
   return cards.flatMap(c=>{
    if(c.removed)return [];
    const text=cardNote(c);
    return outputRows(c).map(s=>[ruleKey(s),c.note??notes.get(ruleKey(s))??text]);
   });
  }
  if(shared){
   target.forEach((s,i)=>notes.set(ruleKey(s),saved[i]?.trim()||''));
   f.policyNotes=doc=>{
    const ordered=noteEntries();
    return doc.Statement.map(s=>{
     const key=ruleKey(s),i=ordered.findIndex(([k])=>k===key);
     return i<0?noteOf(s):ordered.splice(i,1)[0][1];
    });
   };
  }
  function annotations(c,i,required){
   if(!shared||c.removed)return '';
   const text=cardNote(c);
   const dates=new Set(c.rows.map(s=>s.Condition?.DateLessThan?.['acs:CurrentTime']??''));
   const raw=[...dates][0],ms=Date.parse(raw);
   const editable=dates.size===1&&typeof raw==='string'&&(!raw||Number.isFinite(ms))&&(fullBundle(c.rows)||securitySize(c.rows)===c.rows.length||c.rows.every(s=>s.Effect==='Allow'));
   const date=Number.isFinite(ms)?new Date(ms+28800000).toISOString().slice(0,16):'';
   if(data.readOnly)return '<small>用途　'+esc(text||'未记录用途')+'</small>';
   return '<label>授权用途（'+(required?'必填':'可选')+'）<input data-note="'+i+'" maxlength="300" '+(required?'required ':'')+'placeholder="说明需要这项权限的原因" value="'+esc(text)+'"></label>'+
    (editable?'<label>到期时间 · 北京时间（可选）<input type="datetime-local" data-expire="'+i+'" value="'+date+'"></label>':'<small>拒绝规则或复杂条件请在 JSON 中设置时间</small>');
  }
  const effective=new Map();
  function outputRows(c){
   const rows=c.rows.map(s=>effective.get(s)||s);
   if(rows.length===2&&isCreationRead(rows[0])&&!rows.some(listsAll)){
    const query=listFilter(rows[1]);
    if(query)rows.splice(1,0,query);
   }
   return rows;
  }
  const protections=new Map((review?.requestedGuards||[]).map(g=>[g.bucket+'/'+g.prefix,g]));
  const guarded=c=>protections.has(c.path)&&c.rows.some(s=>s.Effect==='Allow'&&[s.Action].flat().includes('oss:PutObject'));
  function tiles(){
   return cards.map((c,i)=>{
    const badges=audit&&!c.added?'<span data-policy-status="'+i+'"></span>':'';
    const shown=c.removed?c:{...c,rows:outputRows(c),purpose:shared?null:review?.purpose};
    const required=shared&&!data.readOnly&&!c.removed&&shown.rows.some(needsNote);
    const flag=required?'<span class="note-flag" title="高危或通配权限需要填写授权用途">待填用途</span>':'';
    const last=c.rows.at(-1);
    const editable=!data.readOnly&&!c.removed&&!listsAll(last)&&last?.Effect==='Allow'&&ecsLabel(last)&&
     (c.rows.length===1||c.rows.length>=2&&isCreationRead(c.rows[0]))&&
     values(last.Action).every(a=>/^ecs:(DescribeInstances|StartInstance|StopInstance|RebootInstance|DeleteInstance|CreateInstance|RunInstances)$/.test(a));
    const releaseControl=!data.readOnly&&!c.removed&&fullBundle(c.rows)?
     (c.rows.length===5?'<button type="button" class="secondary" data-migrate-release="'+i+'">改为默认禁止释放</button>':
     '<label><input type="checkbox" data-release="'+i+'" '+(c.rows[5].Effect==='Allow'?'checked':'')+'> 单独授权释放实例（单台、批量、定时）</label>'):'';
    const upgradeList=!data.readOnly&&!c.removed&&!c.rows.some(listsAll)&&(fullBundle(c.rows)||editable&&c.rows.length>=2||filtered(last)&&isCreationRead(c.rows[0]));
    const upgradeTags=!data.readOnly&&!c.removed&&(fullBundle(c.rows)||isCreationRead(c.rows[0]))&&!tagReads.every(a=>c.rows[0].Action.includes(a));
    const legacyCreate=editable&&c.rows.length===2&&statementKey(withoutTags(c.rows[0].Action))===statementKey(state.creationReads);
    const upgrade=legacyCreate || editable&&c.rows.length===1&&values(last.Action).some(a=>['ecs:DescribeInstances','ecs:CreateInstance','ecs:RunInstances'].includes(a))&&
     Object.keys(last.Condition||{}).every(k=>['StringEquals','DateLessThan'].includes(k))&&Object.keys(last.Condition?.DateLessThan||{}).every(k=>k==='acs:CurrentTime');
    return policyTile(shown,{
     showJson:!audit&&!data.readOnly,
     description:catalog.find(p=>p.key===c.k)?.description,
     tone:c.removed?'removed':c.added?'added':'',
     status:flag+(c.removed?'待删除':c.added?'新增':badges||'已有'),
     guard:guarded(c)?'禁止覆盖 '+protections.get(c.path).region:'',
     control:data.readOnly?'':'<button type="button" class="secondary" data-toggle="'+i+'">'+(c.removed?'恢复':'删除')+'</button>',
     extras:releaseControl+(!data.readOnly&&!c.removed&&[12,13,14].includes(c.rows.length)&&fullBundle(c.rows)&&(c.rows.length<14||!c.rows[0].Action.includes(agentChat))?'<button type="button" class="secondary" data-workbench="'+i+'">补齐 Workbench 和 Agent 对话</button>':'')+(upgradeTags?'<button type="button" class="secondary" data-tag-reads="'+i+'">补齐标签查看</button>':'')+(upgradeList?'<button type="button" class="secondary" data-upgrade-list="'+i+'">补齐查看所有实例</button>':'')+(upgrade?'<button type="button" class="secondary" data-add-reads="'+i+'">'+(legacyCreate?'补齐协议与查询权限':'补齐辅助查询')+'</button>':'')+(editable?'<button type="button" class="rights-link" data-card-tags="'+i+'">编辑标签</button>':'')+annotations(c,i,required)
    });
   }).join('')||(data.readOnly?'<p class="muted">该组尚未授予共享权限。</p>':'<p class="muted">从下方列表添加权限，或指定 OSS 桶和目录。</p>');
  }
  const mapNotice=library.incomplete?'<small class="muted">系统策略库尚未完整加载，部分规则可能未识别。授权内容不变。</small>':'';
  if(data.readOnly){
   box.innerHTML=mapNotice+'<h3>'+esc(data.detailTitle||'当前共享权限')+' · '+cards.length+'</h3><div class="grant-grid">'+(cards.length?tiles():'<p class="muted">暂无直接授权</p>')+'</div>'+
    (audit?'':policySummary(data.groupBase||{Version:'1',Statement:old},'查看授权 JSON'));
   audit?.updateCards();
   return;
  }
  box.innerHTML=mapNotice+'<h3>权限卡片</h3><div class="grant-grid"></div><div data-inputs></div>'+
   '<section class="catalog-picker"><div class="catalog-tools"><input type="search" aria-label="搜索权限" placeholder="搜索可添加权限，如 OSS、ECS、权限管理"><select aria-label="策略类型"><option value="">全部类型</option><option value="System">系统策略</option><option value="Custom">自定义策略</option></select></div>'+
   '<div class="catalog-rows"></div><div class="catalog-nav"><small></small><button type="button" class="secondary">上一页</button><span></span><button type="button" class="secondary">下一页</button></div></section>';
  const grid=box.querySelector('.grant-grid'),list=box.querySelector('.catalog-rows'),nav=box.querySelector('.catalog-nav');
  if(audit){if(!data.groupBase)box.querySelector('h3').textContent='受管直接权限';grid.after(audit)}
  const query=box.querySelector('.catalog-tools input'),type=box.querySelector('.catalog-tools select');
  function choices(){
   const q=fold(query.value),taken=new Set(cards.flatMap(c=>[c.k,...(c.aliases||[])]));
   const rules=new Set(cards.flatMap(c=>c.rows.map(ruleKey)));
   for(const [name,entries] of library.byName)if(entries.length&&entries.every(r=>rules.has(ruleKey(r))))taken.add(name);
   const rows=catalog.filter(p=>!taken.has(p.key)&&(!type.value||p.type===type.value)&&fold([p.name,p.description,titles[p.key],p.key.includes('RAM')?'AK 账号管理':''].join(' ')).includes(q));
   const pages=Math.max(1,Math.ceil(rows.length/6));
   page=Math.max(0,Math.min(page,pages-1));
   list.innerHTML=rows.slice(page*6,page*6+6).map(p=>'<div class="catalog-line"><div style="flex:1;overflow-wrap:anywhere"><strong>'+esc(p.name)+'</strong><small class="catalog-desc">'+esc(p.description||titles[p.key]||p.type)+'</small></div><button type="button" class="rights-link" data-doc="'+esc(p.key)+'">JSON</button><button type="button" class="secondary grant-plus" data-pick="'+esc(p.key)+'" aria-label="添加 '+esc(p.name)+'">＋</button></div>').join('')||'<p>没有匹配的可添加权限</p>';
   nav.querySelector('small').textContent='可添加 '+rows.length+' 项';
   nav.querySelector('span').textContent=(page+1)+' / '+pages;
   nav.firstElementChild.nextElementSibling.disabled=!page;nav.lastElementChild.disabled=page===pages-1;
  }
  query.onkeydown=e=>{if(e.key==='Enter'&&!e.isComposing)e.preventDefault()};
  function showPage(index){
   page=index;
   choices();
   list.scrollTop=0;
  }
  query.oninput=type.onchange=()=>showPage(0);
  const [prev,next]=nav.querySelectorAll('button');
  prev.onclick=()=>showPage(page-1);next.onclick=()=>showPage(page+1);
  const panel=document.createElement('section');
  panel.className='policy-compose';
  const ossTitle='添加指定 OSS 桶或目录权限',jsonTitle='查看或编辑授权 JSON';
  panel.innerHTML='<div class="policy-tools"><button type="button" class="secondary" data-ecs-add>按标签管理 ECS 实例</button>'+
   '<button type="button" class="secondary" data-oss-add>'+ossTitle+'</button><button type="button" class="secondary" data-json-open>'+jsonTitle+'</button></div>'+
   sheet(ossTitle,'<div class="oss-target"><label>桶名（可选）<input data-bucket placeholder="留空表示全部桶" autocomplete="off"></label>'+
    '<label>目录前缀（可选）<input data-prefix placeholder="填写目录前缀" autocomplete="off"></label></div>'+
    '<fieldset class="access-options"><legend>操作权限</legend><div class="option-grid">'+
    [['GetBucketInfo','查看桶信息'],['ListObjects','列举文件'],['GetObject','下载'],['PutObject','上传或覆盖'],['DeleteObject','删除']].map(([v,t])=>
     '<label><input type="checkbox" data-op value="'+v+'">'+t+'</label>').join('')+
    '<label><input type="checkbox" data-no-overwrite>仅上传不覆盖</label></div></fieldset>'+
    '<small>桶名留空时，所选操作适用于全部桶，包括以后新建的桶。添加后可列出本账号全部桶名。其他授权仍然有效。</small>'+
    '<small data-region-row hidden>可同时查看桶信息、列举和下载，不能同时允许覆盖或删除。系统自动查询桶地域。保护按用户和目录生效，不支持已开启或暂停版本控制的桶。撤销上传授权不会删除桶侧保护。</small>'+
    '<p role="status" data-bucket-result></p>'+
    '<footer class="access-actions"><button type="button" data-append>添加权限卡片</button>'+
    '<button type="button" class="secondary" data-oss-cancel>取消</button></footer>','oss-sheet','返回')+
   sheet(jsonTitle,'<div class="between"><button type="button" class="secondary" data-copy-json>复制 JSON</button><div><button type="button" class="secondary" data-edit-json hidden>编辑</button> <button type="button" class="secondary" data-pretty>格式化</button></div></div>'+
   '<small>禁止覆盖通过桶侧规则单独执行，含此规则时请使用卡片调整权限。</small>'+
   '<div data-policy-diff hidden></div><textarea aria-label="授权 JSON" data-document spellcheck="false" rows="12"></textarea><p role="alert" data-json-error></p>','policy-json')+
   '<small role="status" data-count></small><p data-warning></p>';
  box.querySelector('.catalog-picker').before(panel);
  const area=panel.querySelector('[data-document]'),warning=panel.querySelector('[data-warning]'),button=f.querySelector('.primary');
  box.insertAdjacentHTML('beforebegin','<section class="scope-choice" data-tag-editor><div class="scope-title">'+
   '<strong>为项目申请可用标签</strong>'+
   hint('直接给项目所有限制标签范围的权限新增标签范围。仅适用于本次申请中支持标签的 ECS 操作，审批后生效。')+
   '<button type="button" class="secondary" data-add-tag>添加</button></div><div data-tag-rows></div><p role="alert"></p></section>');
  const scopeBox=box.previousElementSibling,notice=scopeBox.querySelector('[role=alert]');
  f.applicationTags=tagEditor(scopeBox,review?.requestedScope,()=>render());
  if(review?.requestedScope&&Object.keys(review.requestedScope).length)scopeBox.insertAdjacentHTML('beforeend','<small>审批时卡片保留申请人提交的最终范围，放宽范围需同步编辑卡片。</small>');
  const allowEmpty=old.length>0||!!data.groupBase||!!f.creatingIdentity;
  const diff=panel.querySelector('[data-policy-diff]'),edit=panel.querySelector('[data-edit-json]');
  let editing=false;
  function displayJson(){
   const preview=diff.childElementCount>0&&!editing;
   diff.hidden=!preview;area.hidden=preview;
   edit.hidden=area.readOnly||(!editing&&!preview);
   edit.textContent=editing?'查看差异':'编辑';
   const pre=diff.firstElementChild,first=pre?.querySelector('del,ins');
   if(pre?.clientHeight&&first&&first.offsetTop>pre.clientHeight-32)pre.scrollTop=first.offsetTop-48;
  }
  edit.onclick=()=>{
   if(editing){
    if(!validate()){area.focus();return}
    editing=false;displayJson();
    return;
   }
   const scroll=diff.firstElementChild.scrollTop;
   editing=true;displayJson();
   area.focus({preventScroll:true});area.scrollTop=scroll;
  };
  const jsonSheet=panel.querySelector('.policy-json'),ossSheet=panel.querySelector('.oss-sheet');
  panel.querySelector('[data-oss-add]').onclick=()=>ossSheet.showModal();
  panel.querySelector('[data-json-open]').onclick=()=>{
   jsonSheet.showModal();
   displayJson();
  };
  const jsonError=jsonSheet.querySelector('[data-json-error]');
  new MutationObserver(()=>{jsonError.textContent=warning.textContent}).observe(warning,{childList:true});
  function compare(d){
   const bound=audit?.bindings;
   const verified=bound&&audit.keys.size===bound.size&&[...bound.values()].every(p=>p.status==='missing'||p.document);
   const baseline=verified&&[...bound.values()].some(p=>p.status!=='normal')?[...audit.keys].flatMap(k=>values(bound.get(k).document?.Statement)):old;
   policyDiff(diff,{Version:'1',Statement:baseline},d,area.value);
   displayJson();
  }
  if(audit)audit.refreshDiff=validate;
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
    if(notice.dataset.error)throw Error(notice.textContent);
    const tags=f.applicationTags();
    const d=parse();
    count.textContent=d.Statement.length+' 条语句';
    if(!d.Statement.length&&!allowEmpty)throw Error('请从列表添加权限，或填写授权 JSON。');
    for(const s of d.Statement){
     if(retained.has(statementKey(s)))continue;
     if(s.Effect==='Allow'&&values(s.Action).some(a=>keyPairOps.includes(a))&&!Object.keys(s.Condition?.StringEquals||{}).some(k=>k.startsWith('acs:RequestTag/')))
      throw Error('密钥对创建或导入缺少请求标签，请移除旧授权并重新添加带标签的实例权限。');
     if(fullRule(s)&&d.Statement.filter(x=>isRelease(x,s)).length!==1)throw Error('请为完整管理单独确认释放权限。旧卡片请先改为默认禁止释放。');
     if(statementKey(s)!==statementKey(scopedRule(s,tags)))throw Error('JSON 与整份申请标签不符，请检查授权条件。');
     if(data.deliveryExpiry&&s?.Condition?.DateLessThan?.['acs:CurrentTime']!==data.deliveryExpiry)
      throw Error('请保留交付到期条件 '+data.deliveryExpiry+'，如需延期请提交交付延期申请。');
     if(Object.hasOwn(s,'NotAction')){
      if(Object.hasOwn(s,'Action'))throw Error('同一条规则不能同时填写 Action 和 NotAction。');
      if(!shared||s.Effect!=='Allow'||!values(s.Resource).length||!values(s.Resource).every(r=>typeof r==='string'&&/^acs:oss:\*:\*:[a-z0-9][a-z0-9-]{1,61}[a-z0-9](\/\*)?$/.test(r)))
       throw Error('NotAction 仅支持组共享权限中的 Allow 规则，请指定具体 OSS 桶或桶下全部对象。');
      const excluded=s.NotAction;
      if(!Array.isArray(excluded)||excluded.length>100||new Set(excluded).size!==excluded.length||
         !excluded.every(a=>typeof a==='string'&&/^oss:[A-Za-z][A-Za-z0-9]*$/.test(a))||
         !['oss:DeleteBucket','oss:DeleteObject','oss:DeleteObjectVersion'].every(a=>excluded.includes(a)))
       throw Error('NotAction 请填写不重复的 OSS 操作名，至少排除删除桶、对象及对象版本。');
     }else if(!['Allow','Deny'].includes(s?.Effect)||![s.Action,s.Resource].every(v=>[v].flat().length&&[v].flat().every(x=>typeof x==='string'&&x.trim())))throw Error('每条语句都需要 Effect、Action 和 Resource。');
    }
    warning.textContent=d.Statement.some(s=>s.NotAction)?'NotAction 允许指定范围内未列出的操作。其他规则仍可单独允许被排除的操作。':
     !d.Statement.length?(old.length&&f.id!=='imported-account'?'将撤销本单管理的全部直接授权。':f.creatingIdentity?'只创建账号，不授予直接业务权限。':'本次无新增权限。'):d.Statement.some(s=>s.Effect==='Allow'&&[s.Action].flat().some(a=>a==='*'||a.endsWith(':*')||a.startsWith('ram:')))?'含管理或通配权限，请核对操作和资源范围。':'';
    compare(d);
    button.disabled=busy;
    return d;
   }catch(err){compare(null);warning.textContent=err.message}
  }
  area.oninput=()=>{
   editing=true;
   const doc=validate();
   if(doc){
    if(shared)for(const [key,text] of noteEntries())notes.set(key,text);
    rebuild(doc.Statement);render(false);
   }
  };
  panel.querySelector('[data-pretty]').onclick=()=>{try{show(parse())}catch(e){warning.textContent=e.message}};
  panel.querySelector('[data-ecs-add]').onclick=()=>{
   try{
    if(busy||(!validate()&&parse().Statement.length))return;
    ecsBuilder((...grants)=>{
     const pending=grants.filter(c=>!cards.some(x=>!x.removed&&id(x.rows)===id(c.rows)));
     if(!pending.length)throw Error('已有相同权限。');
     for(const c of pending)append(c);
    },audit?.dataset.subject,f.instanceTag,f.applicationTags);
   }catch(e){warning.textContent=e.message}
  };
  const protect=ossSheet.querySelector('[data-no-overwrite]');
  const bucketField=ossSheet.querySelector('[data-bucket]'),prefixField=ossSheet.querySelector('[data-prefix]');
  protect.onchange=()=>{
   ossSheet.querySelector('[data-region-row]').hidden=!protect.checked;
   for(const op of ossSheet.querySelectorAll('[data-op][value=PutObject],[data-op][value=DeleteObject]')){
    op.disabled=protect.checked;
    if(protect.checked)op.checked=false;
   }
  };
  const bucketResult=panel.querySelector('[data-bucket-result]');
  function invalidOssField(field,message){
   field.setAttribute('aria-invalid','true');
   field.focus();
   bucketResult.textContent=message;
  }
  function ensureBucketList(){
   const granted=cards.some(c=>!c.removed&&c.rows.some(s=>s.Effect==='Allow'&&!s.Condition&&
    values(s.Resource).includes('*')&&values(s.Action).some(a=>['oss:ListBuckets','oss:*','*'].includes(a))));
   if(!granted&&!cards.some(c=>!c.removed&&c.autoList))
    append({autoList:true,note:'OSS Browser 显示账号全部桶名',rows:[{Effect:'Allow',Action:'oss:ListBuckets',Resource:'*'}]});
  }
  const appendButton=ossSheet.querySelector('[data-append]');
  let lookup;
  ossSheet.oninput=ossSheet.onclose=()=>{
   lookup?.abort();
   lookup=null;
   for(const field of ossSheet.querySelectorAll('[aria-invalid]'))field.removeAttribute('aria-invalid');
   bucketResult.textContent='';
   appendButton.disabled=false;
  };
  function clearOssForm(){
   for(const field of ossSheet.querySelectorAll('input')){
    if(field.type==='checkbox')field.checked=false;
    else field.value='';
   }
   protect.onchange();
   ossSheet.close();
  };
  ossSheet.querySelector('[data-oss-cancel]').onclick=clearOssForm;
  appendButton.onclick=async()=>{
   bucketResult.textContent='';
   const request=new AbortController();
   lookup=request;
   try{
    const bucket=bucketField.value.trim(),prefix=prefixField.value;
    let path=prefix.trim().replace(/^\/+|\/+$/g,'');
    const ops=[...ossSheet.querySelectorAll('[data-op]:checked:enabled')].map(i=>'oss:'+i.value);
    if(protect.checked)ops.push('oss:PutObject');
    if(!bucket&&protect.checked)return invalidOssField(bucketField,'仅上传不覆盖需要指定桶名，以便核对桶地域和保护规则。');
    if(bucket&&(bucket.length<3||bucket.length>63))return invalidOssField(bucketField,'桶名需要 3 至 63 个字符，当前为 '+bucket.length+' 个。');
    if(bucket&&!/^[a-z0-9][a-z0-9-]*[a-z0-9]$/.test(bucket))return invalidOssField(bucketField,'桶名只能包含小写字母、数字和短横线，首尾不能是短横线。');
    if(/[*?$]/.test(path))return invalidOssField(prefixField,'目录前缀不能包含 *、? 或 $。');
    if(!ops.length)throw Error('请至少选择一项操作权限。');
    if(path)path+='/';
    const targetBucket=bucket||'*';
    const scope=targetBucket+'/'+path;
    const d={Statement:[]},arn='acs:oss:*:*:'+targetBucket;
    const info=ops.includes('oss:GetBucketInfo'),listing=ops.includes('oss:ListObjects');
    if(info&&(!listing||path))d.Statement.push({Effect:'Allow',Action:'oss:GetBucketInfo',Resource:arn});
    if(listing){
     const list={Effect:'Allow',Action:info&&!path?['oss:ListObjects','oss:GetBucketInfo']:'oss:ListObjects',Resource:arn};
     if(path)list.Condition={StringLike:{'oss:Prefix':path+'*'}};
     d.Statement.push(list);
    }
    const actions=ops.filter(x=>!['oss:ListObjects','oss:GetBucketInfo'].includes(x));
    if(actions.length)d.Statement.push({Effect:'Allow',Action:actions,Resource:arn+'/'+path+'*'});
    if(protect.checked){
     appendButton.disabled=true;
     bucketResult.textContent='正在查询桶地域…';
     const {region}=await api('/api/ram/oss-region?bucket='+encodeURIComponent(bucket),{signal:request.signal});
     if(request.signal.aborted)return;
     if(!ossSheet.open||!protect.checked||bucket!==bucketField.value.trim()||prefix!==prefixField.value)
      throw Error('配置已变化，请重新添加。');
     if(!/^[a-z]{2}-[a-z0-9-]+$/.test(region))throw Error('桶地域查询失败，请重试。');
     if(busy||cards.some(c=>c.path===scope&&c.rows.some(s=>[s.Action].flat().includes('oss:PutObject'))))throw Error('这个范围已有上传权限，请核对现有卡片。');
     protections.set(scope,{bucket,prefix:path,region});
    }
    if(info&&path){
     const meta=d.Statement.shift();
     if(!cards.some(c=>!c.removed&&c.rows.some(s=>statementKey(s)===statementKey(meta))))append({path:targetBucket+'/',browserScope:true,rows:[meta]});
    }
    if(d.Statement.length)append({path:scope,browserScope:true,rows:d.Statement});
    ensureBucketList();
    bucketResult.textContent='';
    clearOssForm();
    notify('已添加 OSS 权限，请核对卡片');
   }catch(e){
    if(!request.signal.aborted)bucketResult.textContent=e.message;
   }finally{
    if(lookup===request){lookup=null;appendButton.disabled=false}
   }
  };
  function render(write=true){
   if(!cards.some(c=>c.browserScope&&!c.removed))cards=cards.filter(c=>!c.autoList);
   const active=cards.filter(c=>!c.removed);
   effective.clear();
   notice.textContent='';delete notice.dataset.error;
   try{
    const tags=f.applicationTags();
    for(const c of active){
     for(const s of c.rows)effective.set(s,scopedRule(s,tags));
     if(c.rows.length>=6&&fullBundle(c.rows))
      effective.set(c.rows[5],releaseRule(effective.get(c.rows[3]),c.rows[5].Effect==='Allow'));
    }
    const allowed=[...effective.values()].filter(s=>s.Effect==='Allow'&&!bindingTarget(s)&&!retained.has(statementKey(s)));
    const restricted=new Set(),wide=new Set();
    for(const s of allowed){
     const limited=Object.keys(s.Condition?.StringEquals||{}).some(k=>/^acs:(Request|Resource)Tag\//.test(k));
     for(const op of values(s.Action))if((/^ecs:/i.test(op)||op===workbench||op===classicLogin)&&!(op===listInstances&&listsAll(s)))(limited?restricted:wide).add(op.toLowerCase());
    }
    if(restricted.has('ecs:*')&&[...wide].some(op=>op.startsWith('ecs-workbench:')||op.startsWith('ecs:')&&!tagReads.some(a=>a.toLowerCase()===op)&&![...fullOps(),eniRead,...keyPairOps].some(a=>a.toLowerCase()===op)))throw Error('请移除不受标签限制的 ECS 操作。');
    if(restricted.size&&allowed.some(s=>!fullRule(s)&&values(s.Action).some(a=>a==='*'||/^(ecs|tag|ecs-workbench):.*[?*]|^(ecs|tag):(TagResources|UntagResources|CreateTags|DeleteTags|AddTags|RemoveTags)$/i.test(a)||restricted.has(a.toLowerCase())&&wide.has(a.toLowerCase()))))
     throw Error('存在全权、改标签或同操作的不限标签授权，请先移除冲突。');
    if([...wide].some(a=>/^ecs:(describeinstances|startinstance|stopinstance|rebootinstance|deleteinstance|runinstances|createinstance)$/.test(a)))notice.textContent='部分实例操作未限制标签，请核对资源范围。';
   }catch(e){
    notice.textContent=e.message;notice.dataset.error='1';button.disabled=true;
    area.value='';compare(null);
   }
   f.ossGuards=[...new Set(active.filter(guarded).map(c=>protections.get(c.path)))];
   area.readOnly=!!f.ossGuards.length;
   if(area.readOnly)editing=false;
   grid.innerHTML=tiles();
   grid.querySelectorAll('[data-note][required]').forEach(markNote);
   audit?.updateCards();
   box.querySelector('[data-inputs]').innerHTML=[...new Set(active.filter(c=>!c.inferred).map(c=>c.k).filter(Boolean))].map(k=>'<input type="hidden" name="'+field+'" value="'+esc(k)+'">').join('');
   choices();
   if(write&&!notice.dataset.error)show({Version:'1',Statement:active.flatMap(outputRows)});
  }
  function append(c){
   if(busy)return;
   if(data.deliveryExpiry){
    c={...c,rows:structuredClone(c.rows)};
    for(const row of c.rows){
     row.Condition??={};
     row.Condition.DateLessThan??={};
     row.Condition.DateLessThan['acs:CurrentTime']??=data.deliveryExpiry;
    }
   }
   const same=cards.find(x=>id(x.rows)===id(c.rows));
   if(same){
    if(!same.removed)throw Error('已有相同权限。');
    same.removed=false;
    if(c.browserScope)same.browserScope=true;
   }else cards.push({...c,added:true});
   if(cards.length>4)grid.classList.add('expanded');
   render();
  }
  function markNote(input){
   const missing=!input.value.trim();
   input.closest('.policy-tile').querySelector('.note-flag').hidden=!missing;
   input.setAttribute('aria-invalid',String(missing));
   input.setCustomValidity(missing?'高危或通配权限需要填写授权用途。':'');
  }
  grid.oninput=e=>{
   if(e.target.hasAttribute('data-note')){
    const c=cards[e.target.dataset.note];
    c.note=e.target.value.trim();
    if(e.target.required)markNote(e.target);
    for(const row of c.rows)notes.set(ruleKey(row),c.note);
   }
  };
  function setRelease(i,enabled){
   const c=cards[i];
   c.note=c.note??noteOf(c.rows[3]);
   c.rows=[...c.rows.slice(0,5),releaseRule(c.rows[3],enabled),...c.rows.slice(6)];
   render();
  }
  grid.onchange=e=>{
   if(e.target.hasAttribute('data-release'))return setRelease(e.target.dataset.release,e.target.checked);
   if(!e.target.hasAttribute('data-expire'))return;
   const i=e.target.dataset.expire,c=cards[i],value=e.target.value;
   const active=e.target.closest('dialog[open]');
   c.rows=c.rows.map(original=>{
    const s=structuredClone(original);
    const condition=s.Condition??={},dates=condition.DateLessThan??={};
    if(value)dates['acs:CurrentTime']=new Date(value+'+08:00').toISOString();
    else delete dates['acs:CurrentTime'];
    if(!Object.keys(dates).length)delete condition.DateLessThan;
    if(!Object.keys(condition).length)delete s.Condition;
    notes.set(ruleKey(s),noteOf(original));
    return s;
   });
   render();
   if(active)grid.querySelector('[data-expire="'+i+'"]')?.closest('dialog').showModal();
  };
  grid.onclick=e=>{
   const login=e.target.closest('[data-workbench]');
   if(login&&!busy){
    const c=cards[login.dataset.workbench];
    c.note=c.note??noteOf(c.rows[3]);
    if(!c.rows[0].Action.includes(agentChat))c.rows[0]={...c.rows[0],Action:withTags([...withoutTags(c.rows[0].Action),agentChat])};
    c.rows.push(...assetRules(c.rows[3]).slice(c.rows.length-6));
    c.added=true;delete c.k;render();return;
   }
   const tagButtonRead=e.target.closest('[data-tag-reads]');
   if(tagButtonRead&&!busy){
    const c=cards[tagButtonRead.dataset.tagReads],source=c.rows[0];
    c.note=c.note??noteOf(source);
    c.rows=[{...source,Action:withTags(source.Action)},...c.rows.slice(1)];
    c.added=true;delete c.k;render();return;
   }
   const migrate=e.target.closest('[data-migrate-release]');
   if(migrate&&!busy)return setRelease(migrate.dataset.migrateRelease,false);
   const listButton=e.target.closest('[data-upgrade-list]');
   if(listButton&&!busy){
    const c=cards[listButton.dataset.upgradeList],full=fullBundle(c.rows),source=full?c.rows[2]:c.rows[0];
    const query={Effect:'Allow',Action:full?listInstances:withTags([...source.Action,listInstances]),Resource:'*'};
    if(source.Condition?.DateLessThan)query.Condition={DateLessThan:source.Condition.DateLessThan};
    c.note=c.note??noteOf(source);
    c.rows=c.rows.map((s,i)=>i===(full?2:0)?query:s).filter((s,i)=>full||i!==1||!filtered(s));
    c.added=true;delete c.k;render();return;
   }
   const upgrade=e.target.closest('[data-add-reads]');
   if(upgrade&&!busy){
    const c=cards[upgrade.dataset.addReads],row=c.rows.at(-1);
    if(c.rows.length===2){
     c.note=noteOf(row);c.rows=[{...c.rows[0],Action:withTags(creationOps())},row];c.added=true;delete c.k;render();return;
    }
    const reads=values(row.Action).includes('ecs:DescribeInstances')?state.viewReads:creationOps();
    const query={Effect:'Allow',Action:withTags(reads),Resource:'*'};
    if(row.Condition?.DateLessThan)query.Condition={DateLessThan:row.Condition.DateLessThan};
    c.note=noteOf(row);c.rows=[query,row];c.added=true;delete c.k;
    render();return;
   }
   const tagButton=e.target.closest('[data-card-tags]');
   if(tagButton&&!busy){
    const c=cards[tagButton.dataset.cardTags],row=c.rows.at(-1);
    const copy=structuredClone(row),initial=Object.create(null);
    const eq=copy.Condition?.StringEquals||{};
    for(const k of Object.keys(eq))if(/^acs:(Request|Resource)Tag\//.test(k)){
     initial[k.split('/')[1]]=values(eq[k]);delete eq[k];
    }
    if(copy.Condition&&!Object.keys(eq).length)delete copy.Condition.StringEquals;
    if(copy.Condition&&!Object.keys(copy.Condition).length)delete copy.Condition;
    tagButton.closest('dialog').close();
    openDialog('编辑卡片标签',tagFields('仅本卡片')+accessActions('<button type="button" class="primary" data-save-tags>保存标签</button>'));
    const editor=dialog.querySelector('[data-tag-editor]'),read=tagEditor(editor,initial);
    dialog.querySelector('[data-save-tags]').onclick=()=>{
     try{
      const next=scopedRule(scopedRule(copy,read()),f.instanceTag?{SafeProject:values(f.instanceTag)}:{});
      scopedRule(next,f.applicationTags());
      notes.set(ruleKey(next),noteOf(row));
      if(filtered(row)||filtered(c.rows[1])){
       const bounded=hasInstanceTags(next)?next:scopedRule(next,f.applicationTags()),query=taggedList(bounded);
       c.rows=filtered(row)?[c.rows[0],query]:[c.rows[0],query,bounded];
      }else c.rows=c.rows.length>1?[c.rows[0],next]:[next];
      c.added=true;delete c.k;
      render();returnDialog();
     }catch(err){editor.querySelector('[role=alert]').textContent=err.message}
    };
    return;
   }
   const b=e.target.closest('[data-toggle]');if(!b||busy)return;
   const i=Number(b.dataset.toggle),c=cards[i];
   if(c.added){cards.splice(i,1);if(!cards.some(x=>x.path===c.path))protections.delete(c.path)}else c.removed=!c.removed;
   render();
  };
  list.onclick=async e=>{
   const b=e.target.closest('button');if(!b||busy)return;
   const k=b.dataset.pick||b.dataset.doc;
   if(b.dataset.doc){
    openDialog(esc(k),'<pre class="access-json">读取中…</pre>',{wide:true});
    const pre=dialog.querySelector('pre');
    try{pre.textContent=JSON.stringify({Version:'1',Statement:await load(k)},null,2)}catch(err){pre.textContent=err.message}
    return;
   }
   busy=true;button.disabled=area.readOnly=true;b.disabled=true;
   b.setAttribute('aria-busy','true');
   try{
    const rows=await load(k);
    templates.set(k,rows);
    busy=false;append({k,rows});
   }catch(err){busy=false;validate();warning.textContent=err.message}
   finally{area.readOnly=!!f.ossGuards.length;displayJson();b.disabled=false;b.removeAttribute('aria-busy')}
  };
  render(false);
  if(!notice.dataset.error)show({Version:'1',Statement:target});
  else button.disabled=true;
  return validate;
 }
 function programSummary(k,recordLink=false){
  return (k.batch?deliveryTags(k,groupTag(k)):'')+(k.batch?'<p>交付编号　'+escapeHtml(k.batch)+(k.targetKey?'':'　·　有效期至'+(k.until?timelineTimeFormat.format(k.until):'停传或完成'))+'</p>':'<p>申请模板　'+escapeHtml(k.requestedPolicies?.join('、')||'自定义或历史申请')+'</p>')+
   (recordLink?(k.requestedDocument||k.approvedDocument?'<button type="button" class="rights-link" data-program="record" data-id="'+k.id+'">查看申请记录</button>':''):
    policySummary(k.requestedDocument,'申请 JSON')+policySummary(k.approvedDocument,'批准 JSON'))+
   (!k.approvedDocument&&k.policies?'<p>批准策略　'+escapeHtml(k.policies.join('、')||'无')+'</p>':'');
 }
 function removeIdentityButton(kind,ref,name){
  if(state.role!=='cto'||!name)return '';
  return '<button type="button" class="secondary decision-rejected-text" data-remove-kind="'+kind+'" data-remove-ref="'+escapeHtml(String(ref))+'" data-remove-name="'+escapeHtml(name)+'">删除账号</button>';
 }
 function personalRemovalList(login){
  const member=state.teamDirectory.find(m=>m.login===login);
  const names=[...state.archivedRam.filter(x=>!x.company&&x.member===login).map(x=>x.name),
   ...state.programKeys.filter(k=>!k.root&&!k.targetKey&&k.applicant===login&&['Active','Inactive'].includes(k.keyState)).map(k=>k.name)];
  const ram=currentCards().find(c=>c.id===member?.id);
  if(ram)names.push(ram.account);
  return names.length?'<p>关联个人账号　'+escapeHtml(names.join('、'))+'</p>':'';
 }
 function removalList(view){
  const section=(title,keys)=>'<div><strong>'+title+' · '+keys.length+' 把</strong>'+keyList(keys)+'</div>';
  const live=section('云端当前',view.keys);
  if(!view.changed)return live;
  return '<strong class="decision-rejected-text">AK 清单已变化</strong>'+
   '<div class="removal-lists">'+section('绑定时',view.boundKeys)+live+'</div>'+
   '<label class="removal-ack"><input type="checkbox" required name="confirmChanged">'+
   '<span>我已核对变化，确认按云端当前清单删除</span></label>';
 }
 function removeIdentity(kind,ref,name){
  if(state.role!=='cto')return;
  const person=kind==='member',bound=kind==='bound',expected=person?ref:name;
  openDialog(person?'删除人员':'删除云账号','<form class="rule" data-remove-identity><h3>'+escapeHtml(name)+'</h3>'+
   (person?'<label>删除范围<select name="mode"><option value="memberAll" selected>删除人员及个人 RAM、AK 和权限</option><option value="memberOnly">仅删除人员，保留云权限</option></select></label>'+
    '<p>工作台登录将失效。保留项目组和项目账号，唯一负责人移除后留空。</p>'+personalRemovalList(ref):'')+
   (bound?'<div class="removal-preview" aria-live="polite"></div><button class="secondary" type="button" data-refresh-keys hidden>重新核对 AK 清单</button>':'')+
   '<p class="decision-rejected-text" data-impact></p><label>输入 '+escapeHtml(expected)+' 确认删除<input required autocomplete="off" name="confirm"></label>'+
   roleProof()+'<p class="form-result" role="alert"></p>'+accessActions('<button type="submit" class="primary">确认删除</button>')+'</form>');
  const f=dialog.querySelector('[data-remove-identity]'),mode=()=>person?f.elements.mode.value:kind;
  let preview;
  const submit=f.querySelector('[type=submit]'),refresh=f.querySelector('[data-refresh-keys]');
  async function loadKeys(){
   const box=f.querySelector('.removal-preview');
   preview=null;
   refresh.hidden=submit.disabled=true;
   f.elements.confirm.value=f.querySelector('[data-proof]').value='';
   box.textContent='正在核对云端 AK 清单…';
   try{
    const view=await api('/api/ram/removal-preview',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-TOKEN':csrf},
     body:JSON.stringify({uid:ref})});
    if(!f.isConnected)return;
    if(view.name!==name||!view.ticket||!Array.isArray(view.keys)||!Array.isArray(view.boundKeys)||typeof view.changed!=='boolean')
     throw Error('账号或清单信息不完整，请刷新后重试。');
    box.innerHTML=removalList(view);
    preview=view;
    submit.disabled=false;
   }catch(err){
    box.textContent=err.message;
    refresh.hidden=false;
   }
  }
  if(bound){refresh.onclick=loadKeys;loadKeys()}
  function impact(){
   const keep=mode()==='memberOnly';
   f.dataset.localOnly=String(keep);
   if(person)submit.textContent=keep?'仅删除人员':'删除人员及个人账号';
   f.querySelector('[data-impact]').textContent=keep?'阿里云账号、密钥和权限仍然有效。':
    '将永久删除'+(person?'该人员的个人云账号':'该 RAM 用户')+'及名下全部 AK、登录密码和授权，可能中断业务。';
  }
  impact();
  if(person)f.elements.mode.onchange=()=>{f.elements.confirm.value='';f.querySelector('[data-proof]').value='';impact()};
  f.onsubmit=async e=>{
   e.preventDefault();e.stopPropagation();
   if(busy||submit.disabled)return;
   if(f.elements.confirm.value!==expected)return f.querySelector('.form-result').textContent='输入的名称不一致。';
   const data={kind:mode(),ref,confirm:expected};
   if(bound){
    if(!preview||preview.changed&&!f.elements.confirmChanged?.checked)return;
    data.ticket=preview.ticket;
    data.confirmChanged=preview.changed;
   }
   await send('deleteIdentity',data,f);
   if(bound&&f.isConnected){
    preview=null;
    submit.disabled=true;
    refresh.hidden=false;
    f.querySelector('.removal-preview').textContent='再次提交前，请重新核对清单。';
   }
  };
 }
 for(const parent of [app,dialog])parent.addEventListener('click',e=>{
  const b=e.target.closest('[data-remove-kind],[data-remove-member]');
  if(!b||state.role!=='cto')return;
  if(b.hasAttribute('data-remove-member')){
   const m=directMember();if(m)removeIdentity('member',m.login,m.name);
  }else removeIdentity(b.dataset.removeKind,b.dataset.removeRef,b.dataset.removeName);
 });
 function directMember(){
  return state.role==='cto'&&state.teamDirectory?.find(m=>m.supported&&m.id===teamIds[audience()]);
 }
 function resetMemberPassword(){
  const member=directMember();
  if(!member||!app.querySelector('#people [aria-pressed=true]'))return;
  openDialog('重置工作台密码','<form id="member-reset" class="rule">'+
   '<p>员工　<strong>'+escapeHtml(member.name)+'</strong>（'+escapeHtml(member.login)+'）</p>'+
   '<p class="muted">重置后，该员工的工作台会话将失效，下次登录须修改密码。RAM 密码和 AK 保持不变。</p>'+
   '<label>复验 CTO 工作台密码<input type="password" data-proof required autocomplete="current-password" maxlength="128"></label>'+
   newPasswordFields()+
   '<p role="alert" class="form-result"></p><button class="primary">确认重置密码</button></form>');
  const f=dialog.querySelector('#member-reset'),message=f.querySelector('[role=alert]');
  f.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   if(busy)return;
   const {newPassword,confirmation}=Object.fromEntries(new FormData(f));
   if(newPassword!==confirmation){message.textContent='两次输入的新密码不一致。';return}
   if(newPassword.trim()!==newPassword||[...newPassword].length<8){message.textContent='新密码需要 8–128 个字符，首尾不能有空白。';return}
   message.textContent='';
   f.elements.newPassword.value=f.elements.confirmation.value='';
   send('resetMemberPassword',{member:member.login,newPassword,confirmation},f);
  };
 }
 function directGrant(){
  const member=directMember();
  if(!member)return;
  openDialog('直接授权 · '+escapeHtml(member.name),'<p>新账号继承已批准的组权限。已有账号和密钥保持不变，修改权限请打开对应卡片。</p><div class="list">'+
   '<button type="button" class="pick" data-grant-kind="ram">新建个人 RAM</button>'+
   '<button type="button" class="pick" data-grant-kind="ak">新建个人 AK</button></div>');
  for(const button of dialog.querySelectorAll('[data-grant-kind]'))button.onclick=()=>programForm([],null,null,button.dataset.grantKind==='ram',member);
 }
 async function programForm(groups,review,target,consoleMode=false,member=null){
  const item=target||review,project=item?!!item.root:groups.length>0;
  const consoleAccount=item?!!item.console:consoleMode;
  const title=member?'新建 · '+(consoleAccount?'个人 RAM':'个人 AK'):(project?'项目':'个人')+(consoleAccount?'账号':' AK')+(target||review?.targetKey?' 权限变更':' 申请');

  openDialog((review?'审批':'')+title,'<form class="rule" id="'+(project||item?'program-form':'personal-ak-form')+'">'+
   '<h3>'+escapeHtml(member?member.name+' ('+member.login+')':item?nameOf(item.applicant):state.role==='cto'?groups[0].name:people[demoDeveloper().person].name)+(consoleAccount?!project?' · 个人控制台':' · 项目控制台':' · 阿里云程序访问')+'</h3>'+
   (!project&&consoleAccount?'<p>首次登录须绑定 MFA，禁止自行创建 AK。</p><p class="muted">系统按成员姓名拼音生成 RAM 用户名，重名时自动加序号。</p>':consoleAccount?'<p>项目专用控制台账号，不创建 AK。默认仅项目负责人可验密下载，下发后负责人可设置可见成员。</p>':'<p class="muted">用于 SDK、程序或工具，不开通控制台，不继承个人 RAM 权限。'+(project?'仅用于项目生产。默认仅项目负责人可验密下载，下发后负责人可设置可见成员。':'默认长期有效。')+'</p>')+
   (item?'<p>'+escapeHtml(item.project||(consoleAccount?'个人 RAM':'个人程序'))+' · '+escapeHtml(item.masked||item.name)+' · '+escapeHtml(item.purpose)+'</p>'+(review?policySummary(review.requestedDocument,'查看申请原文'):'保留原凭证，只替换此身份的直接授权。'):
    project?'<label>生产项目<select name="root" required>'+groups.map(g=>'<option value="'+g.root+'">'+escapeHtml(g.name)+'</option>').join('')+'</select></label>':'')+
   '<div data-list>正在读取可选策略…</div>'+
   (review?'<label>工作台登录密码<input data-proof type="password" autocomplete="current-password" required></label><p class="form-result" role="alert"></p><button disabled class="primary">确认并下发</button>':ramFooter(false,state.role==='cto'))+'</form>',{wide:true});
  const f=dialog.querySelector('form'),result=f.querySelector('.form-result');
  const finish=loadingPolicies();
  f.creatingIdentity=!target&&!review?.targetKey;
  if(f.creatingIdentity)f.querySelector('[data-list]').insertAdjacentHTML('beforebegin','<p class="muted">不添加权限卡片即可只创建账号。个人身份保留登录和密钥保护规则。</p>');
  const keyId=target?.id||review?.targetKey;
  f.sharedDelivery=!!(item?.sharedDelivery||state.programKeys.find(k=>k.id===keyId)?.sharedDelivery);
  if(item?.batch&&!f.sharedDelivery)f.instanceTag=[groupTag(item)];
  const audit=keyId?addAudit(f.querySelector('[data-list]'),'program-'+keyId):null;
  let read;
  f.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   if(f.querySelector('.primary').disabled)return;
   const fd=new FormData(f),policies=fd.getAll('policy'),document=read();
   if(!document||f.querySelector('.primary').disabled)return;
   if(review)return send('program',{operation:'approve',id:review.id,policies,document,approve:true},f);
   const reason=fd.get('reason').trim();
   if(!reason)return result.textContent='请填写申请原因。';
   if(member&&consoleAccount)return send('directRam',{member:member.login,policies,document,reason},f);
   send('program',{operation:'request',member:member?.login,console:consoleAccount,root:Number(fd.get('root')||0),targetKey:target?.id,requestedPolicies:policies,document,reason},f);
  };
  try{
   const data=await api('/api/ram/policies'+(target?'?refresh=true&account=program-'+target.id:''));
   if(target&&(!data.matched||data.name!==target.name))throw Error('程序身份或授权已变化，请核对云端绑定。');
   const key=state.programKeys.find(k=>k.id===keyId);
   if(key?.batch&&key.until)data.deliveryExpiry=new Date(key.until).toISOString().replace('.000Z','Z');
   data.auditPanel=audit;
   read=await cardForm(f,f.querySelector('[data-list]'),data,review,'policy');
  }catch(err){f.querySelector('[data-list]').textContent=err.message}finally{finish()}
 }

 function ramFooter(review,cto,inline=false){
  const submit='<button disabled class="primary" value="submit">'+(cto?'确认并下发':'提交给 CTO')+'</button>';
  return '<label>'+(cto?'处理意见':'申请原因')+'<textarea name="reason" required rows="3" maxlength="500" placeholder="'+(cto?'说明处理依据':'说明项目、用途及所需访问范围')+'"></textarea></label>'+
   (cto?'<label>工作台登录密码<input type="password" data-proof required autocomplete="current-password"></label>':'')+
   '<p class="form-result" role="alert"></p>'+
   (employeeAccess()&&!review?accessActions(submit,inline):'<div class="oss-buttons">'+submit+
    (review?'<button class="secondary oss-reject" formnovalidate value="reject">驳回</button>':'')+'</div>');
 }
 async function ramApply(review,close=false){
  const person=review?.person??demoDeveloper().person;
  const existing=ownedRamAccounts({person})[0];
  const pending=state.grants.find(g=>g.person===person&&g.status==='待 CTO 审批')||
   state.programKeys.find(k=>!k.root&&k.console&&!k.targetKey&&k.status==='待审批');
  if(!review&&close&&existing){
    if(pending)return openDialog('已有待审批申请','<p>申请 #'+pending.id+' 正在审批。</p>');
    openDialog('注销 RAM 账号','<form class="rule"><p>'+escapeHtml(existing.name)+' · 请先移除项目、角色与直接授权。</p><label>注销原因<textarea required maxlength="1000" name="reason"></textarea></label><p class="form-result"></p>'+accessActions('<button class="primary">提交给 CTO</button>')+'</form>');
    const f=dialog.querySelector('form');
    f.onsubmit=e=>{e.preventDefault();e.stopPropagation();send('account',{operation:'close',content:f.elements.reason.value.trim()},f)};
   return;
  }
  if(!review&&pending)return openDialog('RAM 申请','<p>申请 #'+pending.id+' 正在等待 CTO 审批。</p><p>'+escapeHtml(pending.content||pending.purpose||'')+'</p>'+(pending.requestedDocument?policySummary(pending.requestedDocument,'申请 JSON'):''));
  openDialog(review?'审批个人 RAM':'申请个人 RAM','<form class="rule" id="ram-create"><h3>'+escapeHtml(people[person].name)+' · 个人 RAM</h3><p>仅限控制台登录，首次登录须绑定 MFA。不可自行创建 AK，业务权限从所属组获取。</p>'+
   (review?'<p>申请原因　'+escapeHtml(review.content)+'</p><p class="muted">系统按成员姓名拼音生成 RAM 用户名，重名时自动加序号。</p>':'')+
   ramFooter(review,!!review).replace(' disabled','')+'</form>');
  const f=dialog.querySelector('#ram-create');
  f.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   const fd=new FormData(f),content=fd.get('reason').trim(),approve=e.submitter?.value!=='reject';
   if(!content)return f.querySelector('.form-result').textContent='请填写说明。';
   if(review)return send('accountReview',{id:review.id,approve,note:content,policies:[],direction:'attach'},f);
   send('account',{operation:'create',requestedPolicies:[],content},f);
  };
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
  const audit=addAudit(area,a.id);
  const finish=loadingPolicies();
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
    '<div data-add></div>';
   data.auditPanel=audit;
   read=await cardForm(f,area.querySelector('[data-add]'),data,review,'add');
  }catch(err){area.textContent='无法核对云端策略：'+err.message}finally{finish()}
 }
 const teamIds=['ram-lin-xiao','ram-zhao-yu','ram-zhou-ming','ram-xiaoyang','ram-lihong'];
 const mine=()=>teamIds[demoDeveloper().person];
 const owners=r=>r.owners||[teamIds[groupLeader(r)]];
 const isOwner=r=>state.role==='developer'&&owners(r).includes(mine());
 const groupDoc=r=>r?.approvedDocument||policyDoc(r?.final||[]);
 const akGrant=root=>state.sharedAk.find(r=>r.root===root&&r.status==='已批准');
 function ossSession(g){
  return {Version:'1',Statement:(g.approvedDocument?.Statement||[]).filter(s=>s.Effect==='Deny'||
   values(s.Action).every(a=>/^oss:[A-Za-z*]+$/.test(a))&&values(s.Resource).every(x=>/^acs:oss:[^:]*:[^:]*:[a-z0-9][a-z0-9-]{1,61}[a-z0-9](\/.*)?$/.test(x)))};
 }
 function isCreationRead(s){
  return s?.Effect==='Allow'&&s.Resource==='*'&&[state.creationReads,state.viewReads,creationOps(),[...creationOps(),...keyPairOps],[...creationOps(),...keyPairOps,listInstances],[...state.creationReads,behavior,listInstances],[...state.viewReads,listInstances],[...creationOps(),listInstances]].some(list=>list?.length&&statementKey(withoutTags(s.Action))===statementKey(list));
 }
 function ecsSession(g,key='SafeProject',value=groupTag(g)){
  const Statement=[];
  for(const row of g.approvedDocument?.Statement||[]){
   if(row.Effect==='Deny'){Statement.push(row);continue}
   const ops=values(row.Action);
   const p=ops.every(a=>/^ecs:(RunInstances|CreateInstance)$/.test(a))?'acs:RequestTag/':
    ops.every(a=>/^ecs:(DescribeInstances|StartInstances?|StopInstances?|RebootInstances?|DeleteInstances?)$/.test(a))?'acs:ResourceTag/':'';
   const eq=row.Condition?.StringEquals;
   if(!p||!values(eq?.[p+'SafeProject']).length||values(eq[p+'SafeProject']).some(t=>!groupTags(g).includes(t))||Object.hasOwn(eq,p+key)&&!values(eq[p+key]).includes(value))continue;
   const next=structuredClone(row);
   next.Condition.StringEquals[p+key]=value;
   Statement.push(next);
  }
  if(Statement.some(s=>s.Effect==='Allow'&&values(s.Action).some(a=>['ecs:RunInstances','ecs:CreateInstance'].includes(a))))
   for(const row of g.approvedDocument.Statement){
    const ops=values(row.Action);
    if(row.Effect==='Allow'&&state.creationReads.length&&state.creationReads.every(a=>ops.includes(a))&&ops.every(a=>fullOps().includes(a)||tagReads.includes(a)||a===listInstances&&listsAll(row)))
     Statement.push({...row,Action:state.creationReads});
   }
  return {Version:'1',Statement};
 }
 function sessionTypes(g){
  const allowed=doc=>doc.Statement.some(s=>s.Effect==='Allow');
  const types=[];
  if(g.approvedDocument?allowed(ossSession(g)):g.final?.some(s=>s.effect==='Allow'))types.push('OSS');
  if(!g.personal&&groupTags(g).some(v=>allowed(ecsSession(g,'SafeProject',v))))types.push('ECS');
  return types;
 }
 function projectSessions(g){
  const cto=state.role==='cto',types=sessionTypes(g);
  const enabled=g.cloudPolicy&&types.length;
  const rows=g.ids.map(id=>{
   const a=accountById(id),login=state.teamDirectory.find(m=>m.id===id)?.login;
   if(!a||!login||(!cto&&login!==identity))return '';
   const ticket=state.tickets.find(t=>t.grant_id===g.id&&t.actor===login);
   const cmd=ticket?(cto?'等待领取':'验密下载'):cto?'选择下发':'暂无待领取凭证';
   return '<div class="row between"><span>'+escapeHtml(people[a.person].name+' · '+a.name)+'</span><button class="secondary" data-sts="'+g.id+'" data-target="'+escapeHtml(id)+'" data-ticket="'+escapeHtml(ticket?.id||'')+'" '+((!!ticket===cto)?'disabled':'')+'>'+cmd+'</button></div>';
  }).join('');
  openDialog('项目 STS','<h3>'+escapeHtml(g.name)+'</h3><p>默认不签发。CTO 选择成员并验密后，成员有 10 分钟领取一次。凭证有效 15 分钟。</p>'+
   (enabled?'<p>可选范围　'+types.join('、')+'。仅使用已批准的共享 RAM 权限，保留拒绝规则和时间条件。</p>'+(types.includes('ECS')?tagInfo(groupTags(g)):'')+rows:'<p class="muted">请先在共享 RAM 权限中申请指定桶或带组标签的实例权限。</p>'));
  dialog.querySelectorAll('[data-sts]').forEach(b=>b.onclick=()=>sessionDialog(b));
 }
 function serviceRoles(g){
  const items=state.workloads.filter(x=>x.root===g.root);
  const owner=isOwner(g)||state.role==='cto';
  const card=x=>{
   const active=x.status==='已批准'&&!x.revoke&&!x.revokedBy;
   const revoke=owner&&active&&!items.some(y=>y.revoke===x.id&&y.status==='待审批');
   return '<article class="row"><div class="between"><strong>'+escapeHtml((x.revoke?'撤销 · ':'')+x.name)+'</strong>'+chip(x.revokedBy?'已撤销':escapeHtml(x.status),active?'good':'')+'</div><p>'+escapeHtml(x.role+' · '+x.region+' · '+x.instances.length+' 台')+'</p><button class="secondary" data-work="'+x.id+'">查看详情</button> '+(revoke?'<button class="secondary" data-revoke="'+x.id+'">申请撤销</button>':'')+'</article>';
  };
  openDialog('项目服务角色','<h3>'+escapeHtml(g.name)+'</h3><p>同一角色可以绑定多台 ECS。实例内能够访问元数据的程序都可能使用这些权限。现有程序的 AK 保持不变。</p>'+
   (owner?'<button class="primary" data-new-service>申请服务角色</button>':'')+(items.map(card).join('')||'<p class="muted">暂无服务角色</p>'));
  dialog.querySelector('[data-new-service]')?.addEventListener('click',()=>serviceForm(g));
  dialog.querySelectorAll('[data-work],[data-revoke]').forEach(b=>b.onclick=()=>{
   const item=items.find(x=>x.id===Number(b.dataset.work||b.dataset.revoke));
   if(b.dataset.revoke)serviceForm(g,item);else serviceDetail(item);
  });
 }
 app.addEventListener('click',e=>{
  const b=e.target.closest('[data-work-review]');
  if(b)serviceDetail(state.workloads.find(x=>x.id===Number(b.dataset.workReview)));
 });
 function serviceDetail(x){
  const review=state.role==='cto'&&x.status==='待审批';
  openDialog(x.revoke?'撤销项目服务角色':'项目服务角色','<h3>'+escapeHtml(x.project+' · '+x.name)+'</h3><p>'+escapeHtml(x.role+' · '+x.region)+'</p><p>绑定实例　'+escapeHtml(x.instances.join('、'))+'</p><p>申请人　'+escapeHtml(x.applicant+' · '+x.reason)+'</p>'+
   (x.deliveryBatch?tagInfo(groupTag(x)):'')+'<p>同机程序可能共享该角色权限。已有其他角色的实例不会被替换。</p><div class="grant-grid">'+x.requestedDocument.Statement.map(s=>policyTile({rows:[s]})).join('')+'</div>'+policySummary(x.requestedDocument,'授权 JSON')+
   (review?'<form class="rule">'+ramFooter(true,true).replace(' disabled','')+'</form>':'<p>'+escapeHtml([x.revokedBy?'已撤销':x.status,x.by,x.note].filter(Boolean).join(' · '))+'</p>'),{wide:true});
  if(!review)return;
  const f=dialog.querySelector('form');
  f.onsubmit=e=>{e.preventDefault();e.stopPropagation();send('workloadReview',{id:x.id,approve:e.submitter.value!=='reject',note:f.elements.reason.value.trim()},f)};
 }
 async function serviceForm(g,remove){
  openDialog(remove?'申请撤销服务角色':'申请项目服务角色','<form class="rule"><h3>'+escapeHtml(g.name)+'</h3>'+
   (remove?'<p>审批后解绑 '+escapeHtml(remove.instances.join('、'))+' 并删除角色 '+escapeHtml(remove.role)+'</p>':
   '<label>服务名称<input name="service" required maxlength="64" placeholder="填写服务名称"></label><label>地域<select name="region" required></select></label><label>选择 ECS（最多 50 台）<select name="instances" multiple required size="5" style="height:auto"></select></label><p class="muted">请确认同机程序可以共享以下权限。</p><div data-editor></div>')+
   ramFooter(false,state.role==='cto')+'</form>',{wide:true});
  const f=dialog.querySelector('form'),msg=f.querySelector('.form-result');
  if(g.deliveryBatch)f.instanceTag=[groupTag(g)];
  let read;
  f.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   const fd=new FormData(f),data={root:g.root,reason:fd.get('reason').trim()};
   if(remove)data.revoke=remove.id;
   else{
    const document=read?.();if(!document)return;
    if(f.ossGuards?.length)return msg.textContent='服务角色不支持用户级禁止覆盖规则';
    Object.assign(data,{name:fd.get('service'),region:fd.get('region'),instances:fd.getAll('instances'),document});
   }
   send('workload',data,f);
  };
  if(remove){f.querySelector('.primary').disabled=false;return}
  const finish=loadingPolicies();
  try{
   const [regions,data]=await Promise.all([ecsList('region'),api('/api/ram/policies')]);
   const region=f.elements.region,instances=f.elements.instances;
   region.innerHTML='<option value="">选择地域</option>'+ecsOptions(regions.items);
   region.onchange=async()=>{
    const selected=region.value;
    instances.replaceChildren();msg.textContent='';
    if(!selected)return;
    try{
     const {items}=await ecsList('instance',selected);
     if(region.value!==selected)return;
     instances.innerHTML=ecsOptions(items.filter(x=>!state.corporate||groupTags(g).includes(x.projectTag)));
     if(!instances.options.length)msg.textContent='该地域暂无符合本组标签的实例';
    }catch(err){msg.textContent=err.message}
   };
   read=await cardForm(f,f.querySelector('[data-editor]'),{...data,attached:[]},null,'policy');
   f.querySelector('[data-no-overwrite]').closest('label').hidden=true;
  }catch(err){msg.textContent=err.message}finally{finish()}
 }
 const instanceStatus=x=>({Running:'运行中',Stopped:'已停止',Starting:'启动中',Stopping:'停止中',Pending:'准备中'})[x.Status]||x.Status;
 const machineConfig=x=>[x.Cpu&&x.Cpu+' 核',x.Memory&&x.Memory/1024+' GiB',x.GPUAmount>0&&x.GPUAmount+' × '+(x.GPUSpec||'GPU')].filter(Boolean).join(' / ');
 const tagLabel=s=>Object.entries(s.tags).map(([k,v])=>k+' = '+v).join('，');
 const yuan=v=>v==null?'待同步':v!==0&&Math.abs(v)<.01?(v<0?'−':'')+'不足 ¥0.01':'¥'+v.toLocaleString('zh-CN',{minimumFractionDigits:2,maximumFractionDigits:2});
 function costSummary(b){
  const rows=Object.entries(b.machines||{}).sort((a,c)=>(c[1].total??-Infinity)-(a[1].total??-Infinity));
  const tags=Object.entries(b.tags||{});
  return '<section class="ecs-cost"><h4>已出账费用</h4><div class="cost-totals">'+[['今日',b.today],['本月',b.month],['累计',b.total]].map(([name,v])=>'<div><small>'+name+'</small><strong>'+yuan(v)+'</strong></div>').join('')+'</div>'+
   '<small>'+(b.since?'自 '+escapeHtml(b.since)+' 起统计。':'暂无归属记录。')+(b.updated?'最近同步 '+new Date(b.updated.replace(' ','T')+'Z').toLocaleString('zh-CN',{timeZone:'Asia/Shanghai',hour12:false})+'。':'')+'账单可能延迟 24 小时。'+(b.pending?'部分日期暂无账单。':'')+'</small>'+
   (b.failed?'<p class="warning">部分账单同步失败，保留上次成功金额。</p>':'')+(b.conflict?'<p class="warning">存在跨组归属冲突，相关实例当天费用未计入。</p>':'')+
   (rows.length?'<details><summary>实例费用排名（含历史实例）</summary>'+rows.map(([id,m])=>'<div class="between"><span>'+escapeHtml(id)+'<br><small>最后记录 '+escapeHtml(m.lastSeen)+'</small></span><b>'+yuan(m.total)+'</b></div>').join('')+'</details>':'')+
   (tags.length?'<details><summary>标签累计费用</summary><small>多标签可重复命中，组总额按实例去重。</small>'+tags.map(([t,v])=>'<div class="between"><span>'+escapeHtml(t)+'</span><b>'+yuan(v)+'</b></div>').join('')+'</details>':'')+'</section>';
 }
 function costTrend(m){
  const days=Object.entries(m?.days||{}).sort().slice(-14);
  if(!days.length)return '';
  const max=Math.max(.01,...days.map(([,v])=>Math.abs(v)));
  return '<section class="ecs-cost"><h4>最近 '+days.length+' 个出账日</h4>'+days.map(([d,v])=>'<div class="cost-bar"><time>'+escapeHtml(d)+'</time><span><i style="width:'+100*Math.abs(v)/max+'%"></i></span><b>'+yuan(v)+'</b></div>').join('')+'</section>';
 }
 async function machineDetail(url,row,m){
  openDialog(escapeHtml(row.InstanceName||row.InstanceId),'<section data-machine role="status">正在核对实例及开机记录…</section>',{wide:true});
  const target=dialog.querySelector('[data-machine]');
  try{
   const x=await api(url+'&region='+encodeURIComponent(row.RegionId)+'&instance='+encodeURIComponent(row.InstanceId));
   const date=v=>v?new Date(v).toLocaleString('zh-CN',{timeZone:'Asia/Shanghai',hour12:false}):'暂无记录';
   const mins=Math.floor((Date.parse(x.now)-Date.parse(x.StartTime))/60000);
   const uptime=x.Status!=='Running'?'当前未运行':mins>=0?Math.floor(mins/1440)+' 天 '+Math.floor(mins%1440/60)+' 小时 '+mins%60+' 分钟':'暂无启动时间';
   const fields=[['运行状态',instanceStatus(x)],['本次开机时长',uptime],['最近启动（北京时间）',date(x.StartTime)],['开机人（云端调用身份）',x.operator],['实例 ID',x.InstanceId],['地域 / 可用区',x.RegionId+' / '+x.ZoneId],['计算配置',machineConfig(x)],['实例规格',x.InstanceType],['操作系统',x.OSName],['公网出带宽上限',x.InternetMaxBandwidthOut!=null?x.InternetMaxBandwidthOut+' Mbps':''],['计费方式',x.SpotStrategy&&x.SpotStrategy!=='NoSpot'?'抢占式实例':({PostPaid:'按量付费',PrePaid:'包年包月'})[x.InstanceChargeType]||x.InstanceChargeType],['创建时间（北京时间）',date(x.CreationTime)]];
   fields.push(['今日已出账',yuan(m?.today)],['本月已出账',yuan(m?.month)],['累计已出账',yuan(m?.total)]);
   for(const [category,value] of Object.entries(m?.items||{}))fields.push([category+'费用',yuan(value)]);
   if(x.privateIp?.length)fields.push(['内网 IP',x.privateIp.join('，')]);
   fields.push(['匹配标签',x.scopes.map(tagLabel).join('；')]);
   target.innerHTML='<dl class="machine-spec">'+fields.map(([name,v])=>'<div><dt class="muted">'+name+'</dt><dd>'+escapeHtml(v||'未返回')+'</dd></div>').join('')+'</dl>'+costTrend(m);
  }catch(e){target.textContent=e.message}
 }
 async function groupMachines(root,box){
  const url='/api/ram/group-instances?root='+root;
  box.innerHTML='<p class="muted" role="status">正在读取标签…</p><div data-fleet></div>';
  const status=box.querySelector('p'),fleet=box.querySelector('[data-fleet]');
  try{
   const {scopes,regions,billing={}}=await api(url);
   status.insertAdjacentHTML('beforebegin',costSummary(billing));
   if(!scopes.length){status.textContent='暂无已批准的实例标签';return}
   const groups=new Map(),failed=[];
   for(const s of scopes){
    const section=document.createElement('details');
    section.className='scope-row';
    section.innerHTML='<summary><small>'+escapeHtml(s.sources.join(' · '))+'</small><strong>'+escapeHtml(tagLabel(s))+'</strong><span>查询中</span></summary><div class="access-grid"></div>';
    fleet.append(section);groups.set(tagLabel(s),section);
   }
   const queue=regions.slice(),ids=new Set();
   let count=0;
   async function worker(){
    while(queue.length&&dialog.open){
     const region=queue.shift();
     try{
      const rows=await api(url+'&region='+encodeURIComponent(region.id));
      for(const x of rows){
       ids.add(x.InstanceId);
       for(const s of x.scopes){
        const section=groups.get(tagLabel(s));
        if(!section)throw Error('组标签已变化');
        const button=document.createElement('button');
        button.className='secondary machine-card';
        const bill=billing.machines?.[x.InstanceId];
        button.innerHTML=[x.InstanceName||x.InstanceId,x.InstanceId,machineConfig(x),instanceStatus(x)+' · '+x.RegionId,'今日 '+yuan(bill?.today),'累计 '+yuan(bill?.total)].map(v=>'<span>'+escapeHtml(v)+'</span>').join('');
        button.onclick=()=>machineDetail(url,x,bill);
        section.querySelector('.access-grid').append(button);
       }
      }
     }catch(e){failed.push(region.id)}
     count++;
     status.textContent=ids.size+' 台实例，已查询 '+count+' / '+regions.length+' 个地域'+(failed.length?'。未能查询 '+failed.join('、')+'，请重新打开组重试。':'');
     for(const section of groups.values()){
      const n=section.querySelector('.access-grid').childElementCount;
      section.querySelector('span').textContent=n+' 台'+(count<regions.length?'，查询中':failed.length?'，结果不完整':'');
     }
    }
   }
   if(!queue.length){
    status.textContent='资源中心未检索到匹配实例，新建或修改标签后可能稍有延迟。';
    for(const section of groups.values())section.querySelector('span').textContent='0 台';
    return;
   }
   await Promise.all([worker(),worker(),worker()]);
  }catch(e){status.textContent=e.message}
 }
 function projectRemovalButton(panel,team,selector,before=null){
  if(!team||!isOwner(team)||team.personal||deliveryGroupRoots().has(team.root))return;
  const target={root:team.root,...selector};
  const prior=state.identityRemovals.find(x=>x.status==='待审批'&&Object.entries(target).every(([k,v])=>x[k]===v));
  const row=document.createElement('div');
  row.className='oss-buttons';
  row.innerHTML='<button type="button" class="secondary oss-reject" data-project-remove>'+
   (prior?'查看删除申请':'申请删除')+'</button>';
  row.querySelector('button').onclick=()=>prior?viewApplication(permissionItem({...prior,family:'removeIdentity'})):requestProjectRemoval(target);
  panel.insertBefore(row,before);
 }
 function removalScope(r){
  const rows=[['项目组',escapeHtml(r.project)],['所属 RAM',escapeHtml(r.name)]];
  if(!r.console){
   rows.push(['选中 AK',escapeHtml(r.masked)],['状态',r.keyState==='Active'?'启用':'停用']);
   if(r.keyCreated)rows.push(['创建时间（北京时间）',keyTime(r.keyCreated)]);
  }
  return facts(rows)+(r.console?
   '<strong>关联 AK · '+r.keys.length+' 把</strong>'+keyList(r.keys)+
   '<p class="decision-rejected-text">批准后删除整个 RAM 账号及以上全部 AK。</p>':
   '<p>批准后只删除这把 AK，保留所属 RAM、其他 AK 和账号权限。</p>');
 }
 async function requestProjectRemoval(target){
  openDialog(target.console?'申请删除项目专用 RAM':'申请删除项目专用 AK',
   '<form class="rule" data-project-removal><div class="removal-preview" aria-live="polite">正在核对云端清单…</div>'+
   '<label>删除原因<textarea name="reason" required rows="3" maxlength="500"></textarea></label>'+roleProof()+
   '<p class="form-result" role="alert"></p>'+accessActions('<button type="submit" disabled class="primary">提交删除申请</button>')+'</form>');
  const f=dialog.querySelector('[data-project-removal]'),box=f.querySelector('.removal-preview');
  let stamp;
  f.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   const reason=f.elements.reason.value.trim();
   if(!reason){f.querySelector('.form-result').textContent='请填写删除原因';return}
   if(stamp)send('removeIdentity',{...target,stamp,reason},f);
  };
  try{
   const view=await api('/api/ram/project-removal-preview',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-TOKEN':csrf},body:JSON.stringify(target)});
   if(!f.isConnected)return;
   if(!view.stamp||view.console!==target.console||(target.console?!Array.isArray(view.keys):view.masked!==target.masked))
    throw Error('无法核对删除范围，请刷新重试。');
   box.innerHTML=removalScope(view);
   stamp=view.stamp;
   f.querySelector('[type=submit]').disabled=false;
  }catch(err){box.textContent=err.message}
 }
 function identityReview(req){
  if(!req||state.role!=='cto')return;
  const pending=req.status==='待审批',expected=req.console?req.name:req.masked;
  openDialog(permissionItem(req,'removeIdentity').type,'<form class="rule" data-identity-decision>'+
   '<p>'+escapeHtml(nameOf(req.applicant))+' · '+escapeHtml(req.created)+' · '+escapeHtml(req.status)+'</p>'+
   removalScope(req)+'<p>删除原因　'+escapeHtml(req.reason)+'</p>'+
   (pending?'<label>处理意见（驳回必填）<textarea name="note" rows="2" maxlength="500"></textarea></label>'+
    '<label>批准时输入 '+escapeHtml(expected)+' 确认删除<input name="confirm" autocomplete="off"></label>'+roleProof()+
    '<p class="form-result" role="alert"></p><div class="oss-buttons"><button class="secondary" value="reject">驳回</button>'+
    '<button class="primary" value="approve">批准并删除</button></div>':'<p>'+escapeHtml(req.note||'')+'</p>')+'</form>');
  if(!pending)return;
  const f=dialog.querySelector('[data-identity-decision]');
  f.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   if(!e.submitter)return;
   const approve=e.submitter.value==='approve',note=f.elements.note.value.trim(),typed=f.elements.confirm.value.trim();
   if(approve?typed!==expected:!note){
    f.querySelector('.form-result').textContent=approve?'请输入上方显示的删除对象':'请填写驳回原因';
    return;
   }
   if(approve&&!confirm(req.console?'确认删除 RAM '+expected+' 及全部 '+req.keys.length+' 把 AK？':'确认仅删除 '+req.name+' 下的 '+expected+'？'))return;
   send('removeIdentityReview',{id:req.id,approve,note,confirm:typed},f);
  };
 }
 function removalReview(req){
  const pending=req.status==='待审批'&&state.role==='cto';
  const current=ossRequests.find(x=>x.root===req.root&&x.status==='已批准'&&latestGrant(x)===x);
  const stale=pending&&current?.id!==req.base;
  const linked=[...state.archivedRam,...state.programKeys,...state.linkedGroups].filter(x=>x.root===req.root&&!x.targetKey&&x.keyState!=='Deleted').map(x=>x.name);
  openDialog('删除组 · '+escapeHtml(req.name),'<form class="rule"><p>'+escapeHtml(nameOf(req.applicant))+' · '+escapeHtml(req.created)+' · '+escapeHtml(req.status)+'</p>'+
   (pending?'<p>批准后将回收组内共享授权、项目账号、AK 与角色，撤销未完成的申请。手动绑定的项目账号和共享云用户组也会删除。</p>'+
    (linked.length?'<p class="warning">一并回收　'+escapeHtml(linked.join('、'))+'</p>':'')+
    (stale?'<p class="warning">组已变更，请驳回后重新申请。</p>':'')+
    ramFooter(true,true).replace('确认并下发','批准删除组'):'<p>'+escapeHtml(req.note||req.purpose)+'</p>')+'</form>');
  if(!pending)return;
  const f=dialog.querySelector('form');
  f.querySelector('.primary').disabled=stale;
  f.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   const approve=e.submitter?.value!=='reject';
   if(approve&&!confirm('确认删除组「'+req.name+'」并回收关联授权？'))return;
   send('removeTeamReview',{id:req.id,approve,note:f.elements.reason.value.trim()},f);
  };
 }
 function hint(text){
  return '<button type="button" class="scope-hint" aria-label="'+escapeHtml(text)+'">!</button>';
 }
 function syncTeam(r){
  const members=state.teamDirectory.filter(m=>r.ids.includes(m.id));
  const summary=[];
  if(r.cloudPolicy)summary.push(['个人 RAM',members.filter(m=>m.console).length+' / '+r.ids.length+' 人已开通']);
  if(akGrant(r.root)?.cloudPolicy)summary.push(['个人 AK',members.filter(m=>m.ak).length+' / '+r.ids.length+' 人已启用']);
  if(!summary.length)return openDialog('权限同步','<p>本组暂无已批准的共享权限。</p>');
  openDialog('权限同步','<form class="rule" data-sync-form><strong>'+escapeHtml(r.name)+'</strong>'+facts(summary)+
   '<p>按已批准的成员名单和共享权限同步到'+cloudLabel()+'。仅同步平台开通的个人身份，跳过手动绑定和未开通的身份，不创建账号或密钥。</p>'+
   roleProof()+'<p class="form-result" role="alert"></p>'+accessActions('<button class="primary">确认同步</button>')+'</form>');
  const form=dialog.querySelector('[data-sync-form]');
  form.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   send('syncTeam',{root:r.root,base:r.id},form);
  };
 }
 function renameTeam(r,linkedGroups){
  const groups=[
   {name:r.cloudTarget,usage:'shared',managed:true},
   {name:akGrant(r.root)?.cloudTarget,usage:'sharedAk',managed:true},
   ...linkedGroups.filter(x=>x.usage==='shared'||x.usage==='sharedAk')
  ].filter(x=>x.name);
  openDialog('修改组名','<form id="rename-team" class="rule group-overview">'+
   '<p>当前组名　<strong>'+escapeHtml(r.name)+'</strong></p>'+
   '<label>新组名<input name="newName" required maxlength="64" autocomplete="off"></label>'+
   '<section class="rule" data-rename-groups>'+(groups.length?
    '<strong>同步修改'+cloudLabel()+'用户组名称</strong>'+
    groups.map(x=>'<p><small>'+usageLabels[x.usage]+'（'+(x.managed?'平台开通':'手动绑定')+'）</small><br>'+escapeHtml(x.name)+'</p>').join('')+
    '<small>共享 RAM 云组名以 safe-team-ram- 开头，共享 AK 以 safe-team-ak- 开头，后接新组名拼音。重名时自动追加序号。</small>':
    '<p>未关联共享云组，仅修改工作台组名。</p>')+'<small>项目专用账号、组成员和权限保持不变。</small></section>'+
   roleProof()+'<p class="form-result" role="alert"></p>'+accessActions('<button class="primary">确认修改</button>')+'</form>');
  const form=dialog.querySelector('#rename-team');
  form.cloudGroups=groups.map(x=>x.name);
  form.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   const newName=form.elements.newName.value.trim();
   if(!newName||newName===r.name){
    form.querySelector('.form-result').textContent=newName?'新组名与当前组名相同。':'请输入新组名。';
    form.elements.newName.focus();
    return;
   }
   send('renameTeam',{root:r.root,base:r.id,name:r.name,newName},form);
  };
 }
 function teamDetail(r){
  const root=ossRequests.find(x=>x.id===r.root)||r;
  const admin=state.role==='cto',request=!admin&&!r.emptyTeam;
  const needsOwner=owners(r).length===0;
  const bound=state.archivedRam.filter(x=>x.root===r.root);
  const boundAccounts=op=>bound.filter(x=>(x.usage==='projectAk'?'api':'console')===op);
  const programAccounts=op=>state.programKeys.filter(k=>k.root===r.root&&(k.console?'console':'api')===op&&!['已驳回','已撤回','已删除'].includes(k.status)&&k.keyState!=='Deleted');
  const awaiting=state.removals.find(x=>x.root===r.root&&x.status==='待审批');
  const canRename=admin&&!r.personal&&!root.personal&&!deliveryGroupRoots().has(r.root||r.id);
  const canDelete=(admin||isOwner(r))&&!r.personal&&!r.deliveryProject&&!root.deliveryProject&&!r.deliveryBatch&&!root.deliveryBatch;
  const akCount=boundAccounts('api').reduce((n,x)=>n+(x.keys?.length||0),0)+
   programAccounts('api').filter(k=>!k.targetKey&&k.masked).length;
  const linkedGroups=state.linkedGroups.filter(x=>x.root===r.root);
  const menu=[['shared','给成员个人 RAM 设置继承共享权限'],['sharedAk','为成员个人 AK 继承共享权限'],['console','项目专用 RAM 账号'],['api',akCount>1?'项目专用 AK（'+akCount+' 把）':'项目专用 AK'],['service','项目服务角色'],['sts','项目 STS']];
  const sections=[
   ['共享权限','成员按已开通的个人身份分别继承共享权限。后续开通账号后，可通过权限同步补齐。'],
   ['组权限','在这里创建项目专用独立账号，分别管理权限和凭据下载范围。'],
   ['其他','管理项目服务角色、临时凭证和成员可切换的项目角色。']
  ].map(([title,help],i)=>{
   const options=menu.slice(i*2,i*2+2).filter(([op])=>!needsOwner||linkedGroups.some(x=>x.usage===op)||boundAccounts(op).length||programAccounts(op).some(k=>!k.targetKey));
   if(!options.length)return '';
   return '<section><div class="between"><h3 class="scope-title">'+title+hint(help)+'</h3>'+
   (i===0&&(admin||isOwner(r))?'<button type="button" class="secondary" data-sync-team>权限同步</button>':'')+'</div><div class="team-menu">'+
   options.map(([op,label])=>'<button type="button" class="secondary" data-team-menu="'+op+'">'+label+'</button>').join('')+'</div>'+
   (i===2?groupRoles(r):'')+'</section>';
  }).join('');
  openDialog(escapeHtml(r.name),'<div class="group-overview">'+
   (canRename?'<div class="between"><h3>项目组信息</h3><button type="button" class="secondary" data-rename-team>修改组名</button></div>':'')+
   facts([['项目负责人',needsOwner?'待指定':escapeHtml(memberText(owners(r)))],['项目内容',escapeHtml(root.purpose)],['创建时间',escapeHtml(root.created)],['成员人数',r.ids.length+' 人']])+
   (needsOwner?'<p class="muted">请先指定一位项目负责人，再配置项目权限。</p>':'')+
   '<div data-group-members></div><div class="tag-request-row">'+
   state.tagRequests.filter(x=>x.root===r.root).map(x=>'<button class="rights-link" data-tag-record="'+x.id+'">标签申请 #'+x.id+' · '+escapeHtml(x.status)+'</button>').join('')+'</div><div class="team-sections">'+sections+'</div>'+
   [...ossRequests,...state.sharedAk].filter(x=>x.root===r.root&&x.status==='待审批').map(x=>'<p class="muted">第 '+x.id+' 号 · '+(x.membership?'人员变更':x.teamOp==='sharedAk'?'共享 AK 权限变更':'共享 RAM 权限变更')+'待 CTO 审批</p>').join('')+timelineMarkup('操作时间线',projectPermissionEvents(r))+'</div>',{wide:true});
  dialog.querySelectorAll('[data-tag-record]').forEach(b=>b.onclick=()=>tagForm(r,state.tagRequests.find(x=>x.id===Number(b.dataset.tagRecord))));
  const sync=dialog.querySelector('[data-sync-team]');
  if(sync)sync.onclick=()=>syncTeam(r);
  if(canRename)dialog.querySelector('[data-rename-team]').onclick=()=>renameTeam(r,linkedGroups);
  teamForm('members',r,null,dialog.querySelector('[data-group-members]'));
  const fleet=document.createElement('details');
  fleet.className='group-fleet';
  fleet.innerHTML='<summary>实例标签与服务器</summary><div></div>';
  dialog.querySelector('.team-sections').after(fleet);
  fleet.ontoggle=()=>{
   if(!fleet.open)return;
   fleet.ontoggle=null;
   groupMachines(r.root,fleet.querySelector('div'));
  };
  const removed=[...bound.filter(x=>!x.company),...linkedGroups,...state.programKeys.filter(k=>k.root===r.root&&k.keyState&&k.keyState!=='Deleted'&&!k.targetKey)];

  if(canDelete&&bound.some(x=>x.company)){
   dialog.querySelector('.group-overview').insertAdjacentHTML('beforeend','<p class="muted">关联了公司只读账号，不能从测试环境删除此项目。</p>');
  }else if(canDelete){
   const remove=document.createElement('button');
   remove.type='button';remove.className='decision-rejected-text section-space';
   remove.textContent=awaiting?'删除申请待审批':request?'申请删除组':'删除组';remove.dataset.deleteTeam=r.root;
   dialog.querySelector('.group-overview').append(remove);
   remove.onclick=()=>{
    if(awaiting)return removalReview(awaiting);
    openDialog(request?'申请删除组':'删除组','<form class="rule" id="delete-team"><h3>'+escapeHtml(r.name)+'</h3>'+
     '<p>删除后，'+r.ids.length+' 位成员将失去该项目的共享权限。项目账号、AK、角色和资源组授权会被收回，待审批申请将失效。</p>'+
     (removed.length?'<p class="warning">将一并删除以下云身份及名下全部 AK　'+escapeHtml(removed.map(x=>x.name).join('、'))+'</p>':'')+
     '<p class="muted">手动绑定的项目账号和共享云用户组也会删除。保留成员个人账号、其他项目授权、服务器、OSS 文件和审计记录。</p>'+
     roleProof()+'<p class="form-result" role="alert"></p>'+accessActions('<button class="decision-rejected-text">'+(request?'提交删除申请':'确认删除组')+'</button>')+'</form>');
    const form=dialog.querySelector('#delete-team');
    form.onsubmit=e=>{
     e.preventDefault();e.stopPropagation();
     send('deleteTeam',{root:r.root,base:r.id},form);
    };
   };
  }
  dialog.querySelectorAll('[data-team-menu]').forEach(b=>b.onclick=()=>{
   const op=b.dataset.teamMenu;
   if(op==='service')return serviceRoles(r);
   if(op==='sts')return projectSessions(r);
   if(op==='api'||op==='console'){
    const consoleMode=op==='console',title=consoleMode?'项目专用 RAM 账号':'项目专用 AK';
    const readOnly=needsOwner||(!isOwner(r)&&!admin);
    const linked=boundAccounts(op);
    const items=programAccounts(op);
    const accounts=items.filter(k=>!k.targetKey);
    const add=readOnly?'':'<button type="button" class="account-add" data-program="request" aria-label="申请'+title+'">＋</button>';
    openDialog(title,'<h3>'+escapeHtml(r.name)+'</h3><div data-team-keys class="grant-grid account-grid">'+
     accounts.map(k=>accountTile(k,'data-account-id="'+k.id+'"')).join('')+
     linked.map(boundProjectTiles).join('')+
     add+'</div>'+(!accounts.length&&!linked.length&&readOnly?'<p>暂无你可查看的'+title+'。可联系项目负责人确认可见范围。</p>':''),{wide:true});
    dialog.querySelector('[data-team-keys]').onclick=e=>{
     const button=e.target.closest('button');
     if(!button)return;
     if(button.dataset.program==='request'&&!readOnly)return programForm([r],null,null,consoleMode);
     const key=accounts.find(k=>k.id===Number(button.dataset.accountId));
     if(!key)return;
     projectKeyDetail(key,r,readOnly);
    };
   }else{
    const links=linkedGroups.filter(x=>x.usage===op);
    if(!links.length)return teamForm(op,r);
    const managed=op==='sharedAk'?akGrant(r.root):r;
    if(links.length===1&&!managed?.cloudTarget)return importedDetail(groupItem(links[0]),false);
    openDialog(usageLabels[op]+'权限','<h3>'+escapeHtml(r.name)+'</h3><div class="team-menu">'+
     links.map(x=>'<button type="button" class="secondary" data-import-view="group:'+escapeHtml(x.uid)+'">'+escapeHtml(x.name)+'</button>').join('')+
     (managed?.cloudTarget?'<button type="button" class="secondary" data-managed-group>'+escapeHtml(managed.cloudTarget)+'</button>':'')+'</div>');
    const system=dialog.querySelector('[data-managed-group]');
    if(system)system.onclick=()=>teamForm(op,r);
   }
  });
 }
 function rosterLines(r){
  const base=ossRequests.find(x=>x.root===r.root&&x.id===r.previous);
  const before=r.priorIds||base?.ids,leaders=r.priorOwners||base?.owners;
  if(!before||!r.ids)return ['缺少变更前名单，无法还原人员差异'];
  const lines=[];
  for(const id of new Set([...before,...r.ids])){
   const member=state.teamDirectory.find(m=>m.id===id);
   const name=r.rosterNames?.[id]||(member?member.name+' ('+member.login+')':id);
   if(!before.includes(id))lines.push('新增'+(r.owners?.includes(id)?'负责人':'成员')+'　'+name);
   else if(!r.ids.includes(id))lines.push('移除'+(leaders?.includes(id)?'负责人':'成员')+'　'+name);
   else if(leaders&&r.owners&&leaders.includes(id)!==r.owners.includes(id))
    lines.push(name+'　'+(leaders.includes(id)?'负责人 → 成员':'成员 → 负责人'));
  }
  if(!leaders||!r.owners)lines.push('负责人历史名单不完整，无法核对身份调整');
  return lines.length?lines:['人员与身份未变更'];
 }
 function permissionHistory(entry,stage='both'){
  const ak=entry.teamOp==='sharedAk'||entry.family==='sharedAk';
  const list=ak?state.sharedAk:ossRequests;
  const group=ak||entry.family==='oss'||entry.teamOp;
  const r=(group&&list.find(x=>x.id===entry.id))||entry;
  if(r.membership){
   const label=r.status==='已批准'?'人员变更明细':r.status==='待审批'?'拟变更人员':'申请内容（未生效）';
   return '<section class="permission-change"><strong>'+label+'</strong>'+rosterLines(r).map(line=>'<p>'+escapeHtml(line)+'</p>').join('')+'</section>';
  }
  const requested=r.requestedDocument?.Statement,approved=r.approvedDocument?.Statement;
  const prev=ak?r.prior:r.submittedAgainst||r.previous;
  const baseline=group&&prev?list.find(x=>x.id===prev&&x.root===r.root)?.approvedDocument?.Statement:
   r.teamOp==='create'||ak&&prev===0?[]:undefined;
  function compare(title,before,after){
   if(!Array.isArray(after))return '';
   if(!Array.isArray(before))return '<details class="permission-change"><summary>'+title+' · 查看权限明细</summary><small>缺少变更前快照，以下仅展示本次记录。</small>'+ruleBreakdown(after)+'</details>';
   const expand=rows=>rows.flatMap(s=>values(s.Action).map(Action=>({...s,Action})));
   const old=expand(before),next=expand(after);
   const keys=rows=>new Set(rows.map(ruleKey));
   const minus=(rows,other)=>{
    const map=new Map();
    for(const s of rows){
     if(other.has(ruleKey(s)))continue;
     const key=ruleKey({...s,Action:[]});
     if(!map.has(key))map.set(key,{...s,Action:[]});
     const actions=map.get(key).Action;
     if(!actions.includes(s.Action))actions.push(s.Action);
    }
    return [...map.values()];
   };
   const added=minus(next,keys(old)),removed=minus(old,keys(next));
   const count=rows=>rows.reduce((n,s)=>n+s.Action.length,0);
   if(!added.length&&!removed.length)return '<p class="muted">'+title+' · 权限无变化</p>';
   return '<details class="permission-change"><summary>'+title+' · 新增 '+count(added)+' 项，移除 '+count(removed)+' 项</summary>'+
    (added.length?'<strong class="delta-add">新增规则</strong>'+ruleBreakdown(added):'')+
    (removed.length?'<strong class="delta-remove">移除规则</strong>'+ruleBreakdown(removed):'')+'</details>';
  }
  const result=stage!=='request'&&r.status!=='已撤回'&&r.status!=='已驳回'&&Array.isArray(approved);
  const proposal=stage==='decision'&&result?'':compare('申请变更',baseline,requested);
  const outcome=result?compare('最终批准',baseline,approved)+(requested?compare('审批调整',requested,approved):''):'';
  return proposal+outcome;
 }
 function teamRecord(r){
  const base=r.teamOp==='sharedAk'?latestGrant(r):ossRequests.find(x=>x.id===r.previous);
  if(state.role==='cto'&&r.status==='待审批'){
   const current=r.previous?latestGrant(r):base;
   const request=r.membership||!current?r:{...r,ids:current.ids,owners:owners(current)};
   return teamForm(r.teamOp,current,request);
  }
  openDialog(escapeHtml(r.name),'<p>'+escapeHtml(r.owner)+' · '+statusText(r.status)+' · '+escapeHtml(r.created)+'</p><p>'+escapeHtml(r.purpose)+'</p><p>负责人　'+escapeHtml(memberText(owners(r)))+'</p><p>成员　'+escapeHtml(memberText(r.ids))+'</p>'+permissionHistory(r)+policySummary(r.requestedDocument,'申请 JSON')+policySummary(r.approvedDocument,'共享权限 JSON')+'<p>'+escapeHtml(r.by||'')+'　'+escapeHtml(r.note||'')+'</p>');
 }
 function rosterAction(form,base,ids,changed){
  if(state.role!=='cto')return;
  const ownersOnly=changed&&!base.deliveryProject&&!base.deliveryBatch&&!base.sharedDelivery&&
   ids.length===base.ids.length&&ids.every(id=>base.ids.includes(id));
  const local=base.localOnly&&!base.deliveryProject&&!akGrant(base.root);
  form.dataset.localOnly=String(!!(ownersOnly||local));
  form.querySelector('[value=submit]')?.replaceChildren(ownersOnly?'确认变更负责人':local?'确认成员变更':'确认并下发');
 }
 function rosterEditor(box,base,writable){
  const original=new Map(base.ids.map(id=>[id,owners(base).includes(id)?'owner':'member']));
  let draft=new Map(original);
  if(box.parentElement.querySelector('[data-member-submit] [type=reset]')){
   box.parentElement.onreset=()=>{draft=new Map(original);draw()};
  }
  const peopleName=id=>people[accountById(id).person].name;
  const options=[['member','项目成员'],['owner','项目负责人']];
  function draw(){
   const position=box.querySelector('.roster-list')?.scrollTop||0;
   const keys=[...draft.keys()].sort((a,b)=>Number(draft.get(b)==='owner')-Number(draft.get(a)==='owner'));
   const currentOwners=keys.filter(id=>draft.get(id)==='owner');
   const tiles=keys.map(id=>{
    const role=draft.get(id),prior=original.get(id),removed=role==='none';
    const sole=role==='owner'&&prior==='owner'&&(currentOwners.length===1||owners(base).length===1);
    const status=removed?'待移除':!prior?'新增':prior!==role?'身份变更':'';
    const edit=base.lockedIds?.includes(id)?'<small>'+(role==='owner'?'项目负责人':'项目成员')+' · 角色绑定中，不能变更</small>':writable&&sole?
     '<small>项目负责人</small><small>需先有另一位已获批的负责人，才能移除或降级。</small>':writable?'<select aria-label="'+escapeHtml(peopleName(id))+' 的身份" data-team-person="'+id+'" '+(removed?'disabled':'')+'>'+
     options.map(([k,t])=>'<option value="'+k+'" '+((removed?prior:role)===k?'selected':'')+'>'+t+'</option>').join('')+'</select>'+
     '<div class="between">'+(prior?'<button class="secondary" type="button" data-restore="'+id+'" '+(prior===role?'disabled':'')+'>恢复</button>':'')+
     (!removed?'<button class="secondary" type="button" data-remove-person="'+id+'">移除</button>':'')+'</div>':
     '<small>'+(role==='owner'?'项目负责人':'项目成员')+'</small>';
    return '<article class="grant-tile member-tile '+(removed?'removed':status?'added':'')+'" data-person-card="'+id+'"><div class="between"><strong>'+escapeHtml(peopleName(id))+'</strong><small>'+status+'</small></div><small>'+escapeHtml(accountById(id).name)+'</small>'+edit+'</article>';
   }).join('');
   const list=state.teamDirectory.filter(c=>!draft.has(c.id)).map(c=>{
    const id=escapeHtml(c.id),label=escapeHtml(c.name);
    return '<button type="button" class="catalog-line" data-add-person="'+id+'" aria-label="添加'+label+'" '+(writable?'':'disabled')+'><span style="flex:1"><strong>'+label+'</strong><small class="catalog-desc">'+escapeHtml(c.login)+'</small></span>'+(writable?'<span class="grant-plus">＋</span>':'')+'</button>';
   }).join('');
   box.innerHTML='<h3>项目成员</h3><div class="grant-grid">'+tiles+
    (writable?'<button type="button" class="person-plus" aria-label="添加成员" aria-expanded="false">＋</button>':'')+'</div>'+
    (writable?'<section hidden data-candidates><h3>其他系统人员</h3><div class="catalog-picker roster-list" role="region" aria-label="其他系统人员" tabindex="0">'+(list||'<p class="muted">所有人员均已列出</p>')+'</div></section>':'');
   const footer=box.parentElement.querySelector('[data-member-submit]');
   if(footer){
    footer.hidden=draft.size===original.size&&[...draft].every(([id,v])=>original.get(id)===v);
    rosterAction(box.parentElement,base,keys.filter(id=>draft.get(id)!=='none'),!footer.hidden);
   }
   if(writable)box.querySelector('.roster-list').scrollTop=position;
  }
  if(writable){
   const warn=message=>notify(message,'bad');
   box.onclick=async e=>{
    const b=e.target.closest('button');if(!b||b.disabled)return;
    if(b.matches('.person-plus')){
     const picker=box.querySelector('[data-candidates]');
     picker.hidden=!picker.hidden;
     b.setAttribute('aria-expanded',String(!picker.hidden));
     if(!picker.hidden)picker.scrollIntoView({block:'nearest'});
     return;
    }
    const {addPerson,removePerson,restore}=b.dataset;
    if(addPerson){
     b.disabled=true;
     try{
      const c=await api('/api/team/eligibility?id='+encodeURIComponent(addPerson));
      if(!b.isConnected||!dialog.open)return;
      if(!c.supported||c.id!==addPerson||!teamIds.includes(c.id))return warn('请选择已启用的工作台成员。');
      draft.set(addPerson,!original.size&&!draft.size?'owner':'member');
     }catch(err){if(b.isConnected&&dialog.open)warn(err.message);return}
     finally{b.disabled=false}
    }
    if(removePerson){if(original.has(removePerson))draft.set(removePerson,'none');else draft.delete(removePerson)}
    if(restore)draft.set(restore,original.get(restore));
    draw();
   };
   box.onchange=e=>{
    const id=e.target.dataset.teamPerson;
    if(id){draft.set(id,e.target.value);draw();box.querySelector('[data-team-person="'+id+'"]')?.focus({preventScroll:true})}
   };
  }
  draw();
  return ()=>({
   ids:[...draft.keys()].filter(id=>draft.get(id)!=='none'),
   owners:[...draft.keys()].filter(id=>draft.get(id)==='owner'),
   changed:draft.size!==original.size||[...draft].some(([id,v])=>v!==original.get(id))
  });
 }
 async function teamForm(op,base,review,inline){
  const admin=state.role==='cto',self=admin?'':mine(),member=op==='members'||op==='join';
  const join=op==='join',create=op==='create',dir=state.groupDirectory.filter(g=>!currentProjects().some(x=>x.root===g.root));
  const ak=op==='sharedAk',source=ak?akGrant(base.root):base;
  const title=({sharedAk:'为成员个人 AK 继承共享权限',members:'项目人员编辑',join:'申请加入组',create:'创建组',shared:'给成员个人 RAM 设置继承共享权限'})[op];

  if(create&&!review){
   openDialog('创建组','<form class="rule" id="team-form"><label>组名<input name="title" required maxlength="64"></label><label>组内容<textarea name="purpose" rows="3" required maxlength="500"></textarea></label><small>你将成为负责人。创建后可分别申请共享 RAM、共享 AK 或其他授权。</small><p class="form-result" role="alert"></p>'+accessActions('<button class="primary">创建组</button>')+'</form>');
   const form=dialog.querySelector('#team-form');
   form.onsubmit=e=>{
    e.preventDefault();e.stopPropagation();
    send('team',{op:'create',name:form.elements.title.value.trim(),purpose:form.elements.purpose.value.trim()},form);
   };
   return;
  }
  if(!review&&join&&!dir.length)return openDialog(title,'<p>暂无可加入的组。</p>');
  const pending=base&&(ak?state.sharedAk:ossRequests).find(x=>x.root===base.root&&x.status==='待审批'&&!!x.membership===member);
  const writable=!!review||(!base||!pending&&(admin||!member||isOwner(base)));
  const roster='<div data-roster></div>';
  const info=review?'<p>申请人　'+escapeHtml(review.owner)+' · '+escapeHtml(review.created)+'</p><p>'+escapeHtml(review.purpose)+'</p><p>负责人　'+escapeHtml(memberText(owners(review)))+'</p><p>成员　'+escapeHtml(memberText(review.ids))+'</p>'+
    (review.membership?permissionHistory(review)+'<p>原负责人　'+escapeHtml(memberText(owners(base)))+'</p>':policySummary(review.requestedDocument,'申请原文')):'';
  const fields=join&&!review?'<label>选择组<select name="root" required>'+dir.map(g=>'<option value="'+g.root+'" '+(g.pending?'disabled':'')+'>'+escapeHtml(g.name)+(g.pending?' · 变更待审批':'')+'</option>').join('')+'</select></label>':create&&!review?'<label>项目名称<input name="title" maxlength="64" required></label><p>负责人　'+escapeHtml(memberText([self]))+'</p>':'<h3>'+escapeHtml(review?.name||base.name)+'</h3>';
  if(inline)inline.innerHTML='<form id="team-form">'+roster+(writable?'<div class="rule" hidden data-member-submit>'+ramFooter(null,admin,true)+'</div>':'')+'</form>';
  else openDialog((review?'审批 · ':'')+title,'<form class="rule" id="team-form">'+fields+info+
   (ak?'<p class="muted">授权给组内成员启用中的个人 AK，不影响个人工作台和项目 AK。后续新增的个人 AK 自动继承。</p>':'')+
   (member&&base?.deliveryProject?'<p class="muted">CTO 批准后同步到订单和它的所有交付组。绑定角色的人员不能移除或变更身份。</p>':'')+
   (member?(join||review?'':roster):'<div data-group-editor>正在读取权限…</div>')+
   (writable?ramFooter(review,admin).replace('申请原因',create?'项目内容':'申请原因').replace('提交给 CTO',ak?'提交共享 AK 权限变更申请':op==='shared'?'提交共享权限变更申请':'提交给 CTO'):'<p class="muted">'+(pending?'第 '+pending.id+' 号'+(pending.membership?'人员变更':'授权变更')+'待审批，当前仅可查看。':member?'人员变更由项目负责人提交。':'当前为查看模式，审批时可调整权限。')+'</p>')+'</form>',{wide:true});
  const f=dialog.querySelector('#team-form');
  if(admin&&member&&review&&base)rosterAction(f,base,review.ids,op==='members');
  f.sharedDelivery=!ak&&!!(base?.sharedDelivery||review?.sharedDelivery);
  if(!f.sharedDelivery&&(base?.deliveryBatch||review?.deliveryBatch))f.instanceTag=[groupTag(base||review)];
  const selection=f.querySelector('[data-roster]')?rosterEditor(f.querySelector('[data-roster]'),base,writable):null;
  if(!writable&&member)return;
  const result=f.querySelector('.form-result');
  let read;
  f.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   if(!writable)return;
   const fd=new FormData(f),reason=fd.get('reason').trim(),approve=e.submitter?.value!=='reject';
   if(!reason)return result.textContent='请填写说明。';
   if(approve&&f.querySelector('.primary').disabled)return;
   const doc=!member&&approve?read():undefined,policies=fd.getAll('policy');
   if(!member&&approve&&!doc)return;
   if(review)return send(ak?'sharedAkReview':'ossReview',{id:review.id,approve,note:reason,document:doc,policies},f);
   const g=join?dir.find(x=>x.root===Number(fd.get('root'))):base;
   const {ids,owners:leaders,changed}=selection?.()||{ids:[],owners:[]};
   if(op==='members'&&!changed)return result.textContent='人员和身份没有变化。';
   if(op==='members'&&!leaders.length)return result.textContent='请至少保留一位项目负责人。';
   send(ak?'sharedAk':'team',{op,prior:source?.id||0,name:fd.get('title'),purpose:reason,document:doc,policies,root:g?.root||0,base:join?g.base:g?.id||0,ids,owners:leaders},f);
  };
  if(member){f.querySelector('.primary').disabled=false;return}
  const editor=f.querySelector('[data-group-editor]');
  const finish=loadingPolicies();
  const groupData={deliveryExpiry:f.sharedDelivery&&source?.until?new Date(source.until).toISOString().replace('.000Z','Z'):null,savedNotes:source?.approvedNotes,groupBase:groupDoc(source),groupKey:source?.cloudPolicy?'Custom/'+source.cloudPolicy:'',
   auditPanel:base&&!create&&source?.cloudTarget?addAudit(editor,(ak?'sharedAk-':'group-')+base.root):null};
  const snapshot=()=>cardForm(f,editor,
   {catalog:[],available:[],...groupData,readOnly:true},
   {requestedDocument:groupDoc(source),requestedGuards:source?.approvedGuards},'policy');
  try{
   const data=await api('/api/ram/policies');
   Object.assign(data,groupData);data.groupHints=source?.policies||source?.requestedPolicies||[];data.readOnly=!writable;
   read=await cardForm(f,editor,data,review||{requestedDocument:data.groupBase,requestedGuards:source?.approvedGuards},'policy');
  }catch(err){
   const box=f.querySelector('[data-group-editor]');
   await snapshot();
   const notice=document.createElement('p');
   notice.textContent='策略目录不可用，已显示组内保存的授权。'+err.message;
   box.append(notice);
  }finally{finish()}
 }
 const keyList=keys=>'<div class="archive-keys">'+(keys?.map(k=>'<span>'+escapeHtml(k.masked)+'　<small>'+(k.status==='Active'?'启用':'停用')+'</small></span>').join('')||'<small>'+(keys?'无 AK':'未核实')+'</small>')+'</div>';
 const archiveRef=x=>(x.company?'company:':'')+x.uid;
 const groupItem=x=>x&&({...x,linkedGroup:true,uid:'group:'+x.uid});
 const importByUid=uid=>uid?.startsWith('group:')?groupItem(state.linkedGroups.find(x=>x.uid===uid.slice(6))):state.archivedRam.find(x=>archiveRef(x)===uid);
 const importPending=uid=>state.importedChanges.some(x=>x.uid===uid&&x.status==='待审批');
 function boundProjectTiles(x){
  const attr='data-import-view="'+escapeHtml(archiveRef(x))+'"';
  if(x.usage!=='projectAk'||!x.keys?.length)return accountTile(boundIdentity(x),attr);
  return x.keys.map((key,i)=>accountTile(boundIdentity(x,key),attr+' data-key-index="'+i+'"')).join('');
 }
 function boundIdentity(x,selected){
  const console=x.usage!=='memberAk'&&x.usage!=='projectAk',keys=x.keys||[];
  const key=selected||keys.find(k=>k.status==='Active')||keys[0];
  return {name:x.name,permissionDescription:x.permissionDescription,console,masked:console?x.name:key?.masked?.replaceAll('•','*'),
   purpose:console?'控制台登录':x.name, keyState:console?null:key?.status,
   status:console?(x.consoleEnabled==null?'待核实':x.consoleEnabled?'使用中':'未开通登录'):'未找到 AK'};
 }
 function identitySummary(k,title){
  return '<div class="between"><strong>'+escapeHtml(title)+'</strong>'+chip(escapeHtml(keyStatus(k)),keyStatus(k)==='使用中'?'good':'')+'</div>'+
   facts([['RAM 登录名',escapeHtml(k.name)],...(!k.console?[['AK',escapeHtml(k.masked||'未找到 AK')]]:[]),
    ['有效期',escapeHtml(k.until?timelineTimeFormat.format(k.until):k.batch?'停传或完成时回收':'未设置到期时间')]]);
 }
 function accountTile(k,attr){
  const until=k.until?'到期 '+timelineTimeFormat.format(k.until):k.batch?'停传或完成时回收':'未设置到期时间';
  return '<button type="button" class="account-tile" '+attr+'><small>'+escapeHtml(keyStatus(k))+'</small>'+
   '<strong>'+escapeHtml(k.masked||k.name||'申请 #'+k.id)+'</strong><span>'+escapeHtml(k.purpose||'未填写用途')+'</span>'+
   '<small>'+escapeHtml(until)+'</small>'+permissionCaption(k.permissionDescription)+'</button>';
 }
 function archivedCards(){
  const member=state.teamDirectory.find(m=>m.id===teamIds[audience()])?.login;
  if(!member)return [];
  return state.archivedRam.filter(x=>x.member===member).flatMap(x=>{
   const key=x.usage==='memberAk';
   const change=x.canApply&&!importPending(x.uid);
   const list=key&&x.keys?.length?x.keys:[null];
   return list.map((selected,i)=>{
    const open='data-import-view="'+escapeHtml(archiveRef(x))+'"'+(key?' data-archive-ak':'')+(selected?' data-key-index="'+i+'"':'');
    const k=boundIdentity(x,selected);
    const edit=change&&list.length===1;
    const action=list.length>1?'账号详情':!edit?'查看权限':state.role==='cto'?'编辑权限':key?'AK 权限变更':'RAM 权限变更';
    return rightsCard(key?'AK':'RAM',key?(k.keyState==='Active'?'green':'orange'):'blue',key?'个人 AK':'个人 RAM',
     (key?(k.masked||x.name)+' · '+keyStatus(k):x.name)+(x.company?'　公司只读':importPending(x.uid)?'　待审批':''),open,
     edit?'data-import-change="'+escapeHtml(x.uid)+'"':open,action,'',x.permissionDescription);
   });
  });
 }
 function inventoryView(box){
  state.archiveSource??=state.companyAvailable?'company':'test';
  const company=state.archiveSource==='company';
  box.innerHTML='<div class="archive-tools"><div class="work-filter-buttons">'+
   '<button class="work-filter" data-source-cloud="company" aria-pressed="'+company+'">公司阿里云 · 只读</button>'+
   '<button class="work-filter" data-source-cloud="test" aria-pressed="'+!company+'">测试阿里云</button></div></div><div data-cloud-list></div>';
  if(state.corporate)box.querySelector('.archive-tools').textContent='公司阿里云 · 真实账号';
  box.querySelectorAll('[data-source-cloud]').forEach(b=>b.onclick=()=>{
   state.archiveSource=b.dataset.sourceCloud;inventoryView(box);
  });
  const hint=app.querySelector(':scope > .warning');
  if(hint)hint.textContent=state.corporate?'公司阿里云 · 账号归档仅登记归属，审批通过后才会下发权限。':company?'公司阿里云仅供查询。绑定只在工作台记录归属，不会修改公司云权限。':'测试阿里云 · '+state.cloudState+'。审批下发及账号回收会实际操作测试云资源。';
  let users;
  function show(view,refresh=false){
   const panel=document.createElement('div');panel.dataset.cloudList='';
   box.querySelector('[data-cloud-list]').replaceWith(panel);
   const groups=view==='groups';
   if(refresh)users=null;
   const request=groups?api('/api/ram/groups').then(users=>({users})):
    (users??=api('/api/ram/inventory'+(company?'?source=company':'')));
   inventory(panel,view,company,request,()=>show(view,true));
  }
  if(!company){
   const tabs=document.createElement('div');
   tabs.className='archive-tools';
   tabs.innerHTML='<div><button class="work-filter" data-cloud-view="users" aria-pressed="true">RAM 用户</button>'+
    '<button class="work-filter" data-cloud-view="keys" aria-pressed="false">全部密钥</button>'+
    '<button class="work-filter" data-cloud-view="groups" aria-pressed="false">云用户组</button></div>';
   box.querySelector('[data-cloud-list]').before(tabs);
   tabs.querySelectorAll('button').forEach(b=>b.onclick=()=>{
    tabs.querySelectorAll('button').forEach(x=>x.setAttribute('aria-pressed',String(x===b)));
    show(b.dataset.cloudView);
   });
  }
  show('users');
 }
 function keyInventory(box,data,refresh){
  const esc=escapeHtml,rows=[],unknown=[];
  for(const [i,account] of data.users.entries()){
   if(!Array.isArray(account.keys)){unknown.push(account.name);continue}
   for(const key of account.keys)rows.push({account,key,i});
  }
  const active=rows.filter(r=>r.key.status==='Active').length;
  const filters=[['all','全部',rows.length],['Active','启用',active],['Inactive','停用',rows.length-active],
   ['unassigned','未归属',rows.filter(r=>!r.account.owner).length]];
  box.innerHTML='<div class="archive-tally"><div><strong>已读取 '+rows.length+' 把 AK</strong><small style="display:block">'+esc(data.at)+' 核对</small></div>'+
   '<button type="button" class="secondary" data-refresh-inventory>刷新清单</button></div>'+
   (unknown.length?'<details class="warning"><summary>'+unknown.length+' 个账号未完整读取，未计入总数</summary><p style="overflow-wrap:anywhere">'+unknown.map(esc).join('、')+'</p></details>':'')+
   '<div class="archive-tools"><div>'+filters.map(([id,label,n])=>'<button class="work-filter" data-key-filter="'+id+'">'+label+' '+n+'</button>').join('')+'</div>'+
   '<input type="search" aria-label="搜索密钥" placeholder="AK 尾号、RAM 账号或归属"></div>'+
   '<p class="muted">托管情况按 RAM 账号记录，多把 AK 共用账号时，无法逐把确认。</p>'+
   '<div class="archive-row archive-labels"><small>AccessKey</small><small>RAM 账号</small><small>归属</small><small>账号托管情况</small></div>'+
   '<div data-key-results></div>';
  const search=box.querySelector('input'),list=box.querySelector('[data-key-results]');
  let filter='all';
  function draw(){
   const q=search.value.trim().toLowerCase();
   box.querySelectorAll('[data-key-filter]').forEach(b=>b.setAttribute('aria-pressed',String(filter===b.dataset.keyFilter)));
   list.innerHTML=rows.map(({account:a,key:k,i})=>{
    if(filter==='unassigned'?a.owner:filter!=='all'&&filter!==k.status)return '';
    const source=a.protected?'连接身份':a.managed?'平台创建':a.imported?'手动绑定':'未归属';
    const usage=usageLabels[a.usage]||'';
    if(![k.masked,a.name,a.display,a.owner,a.uid,source,usage].some(s=>s?.toLowerCase().includes(q)))return '';
    const time=Date.parse(k.created),enabled=k.status==='Active';
    const custody=a.accountHasStoredAk==null?'未核实':a.accountHasStoredAk?'账号已托管':'未托管';
    return '<article class="archive-row" data-key-row><div><strong>'+esc(k.masked)+'</strong> '+chip(enabled?'启用':'停用',enabled?'good':'')+
     '<small>'+(Number.isFinite(time)?timelineTimeFormat.format(time).slice(0,16)+' 创建':'创建时间未知')+'</small></div>'+
     '<div class="archive-keys"><button type="button" class="archive-preview" aria-haspopup="dialog" data-preview-index="'+i+'">'+esc(a.name)+'</button>'+
     (a.owner||a.warning?'<br><small>'+esc([a.owner&&source,a.warning].filter(Boolean).join(' · '))+'</small>':'')+'</div>'+
     '<div>'+(a.owner?'<span class="archive-cell-label">归属　</span>'+esc(a.owner):'<span class="archive-pending">未归属</span>')+(usage?'<small>'+usage+'</small>':'')+'</div>'+
     '<div class="archive-actions"><small>'+custody+'</small></div></article>';
   }).join('')||'<p role="status" class="archive-empty muted">'+(rows.length?'没有匹配的密钥':unknown.length?'暂无已核实的 AK':'当前云账号暂无 AK')+'</p>';
  }
  list.onclick=e=>{
   const button=e.target.closest('[data-preview-index]');
   if(button)previewAccount(data.users[Number(button.dataset.previewIndex)]);
  };
  box.querySelector('[data-refresh-inventory]').onclick=refresh;
  box.querySelectorAll('[data-key-filter]').forEach(b=>b.onclick=()=>{filter=b.dataset.keyFilter;draw()});
  search.oninput=draw;
  draw();
 }
 async function inventory(box,view,company,request,refresh){
  box.innerHTML='<p role="status" class="archive-empty">正在读取云身份…</p>';
  box.setAttribute('aria-busy','true');
  const esc=escapeHtml;
  let data;
  try{data=await request}
  catch(e){
   box.innerHTML='<p role="alert">'+esc(e.message)+'</p><button type="button" class="secondary">重新读取</button>';
   box.querySelector('button').onclick=refresh;return;
  }finally{box.removeAttribute('aria-busy')}
  if(!box.isConnected)return;
  if(view==='keys')return keyInventory(box,data,refresh);
  const groups=view==='groups';
  const rows=groups?data.users.map(r=>({...r,group:true})):data.users,unassigned=rows.filter(r=>!r.owner).length;
  const filters=[['todo','未归档',unassigned],['done','已归档',rows.length-unassigned],['all','全部',rows.length]];
  let mode='todo';
  box.innerHTML='<div class="archive-tally"><div><strong>'+unassigned+' 个'+(groups?'用户组':'账号')+'待绑定</strong><br><small>共 '+rows.length+' 个'+(groups?'云用户组':'用户，'+esc(data.at)+' 核对')+'</small></div>'+
   '<button class="secondary" data-refresh-inventory>刷新清单</button></div>'+
   (rows.some(r=>r.warning)?'<p class="warning">部分账号需核对，相关行已标注。</p>':'')+
   '<div class="archive-tools"><div>'+filters.map(([v,label,n])=>'<button class="work-filter" data-kind="'+v+'">'+label+' '+n+'</button>').join('')+'</div>'+
   '<input type="search" aria-label="搜索云身份或归属" placeholder="名称、UID 或归属"></div>'+
   '<div class="archive-row archive-labels"><small>'+(groups?'云用户组':'RAM 用户')+'</small><small>'+(groups?'用途':'AccessKey')+'</small><small>当前归属</small><small></small></div><div data-results></div>';
  const search=box.querySelector('input'),list=box.querySelector('[data-results]');
  function draw(){
   const q=search.value.toLowerCase().trim();
   box.querySelectorAll('[data-kind]').forEach(b=>b.setAttribute('aria-pressed',String(mode===b.dataset.kind)));
   list.innerHTML=rows.map((r,i)=>{
    if(mode!=='all'&&(mode==='done')!==!!r.owner)return '';
    if(![r.uid,r.name,r.owner,r.display,...(r.keys||[]).map(k=>k.masked)].some(x=>x?.toLowerCase().includes(q)))return '';
    const action=r.warning?'<small class="archive-pending">'+esc(r.warning)+'</small>':!r.owner?'<button class="primary" data-bind-index="'+i+'">'+(company?'绑定归属':'同步到平台')+'</button>':
      r.imported?'<button class="secondary" data-preview-index="'+i+'">查看权限</button>':'<small>'+(r.protected?'连接身份':'已托管')+'</small>';
    const rename=!company&&!r.warning&&r.owner&&!r.protected;
    const viewGroup=groups&&rename&&state.linkedGroups.some(g=>g.uid===r.uid)?
     '<button type="button" class="secondary" data-import-view="group:'+esc(r.uid)+'">查看权限</button>':'';
    const title=groups?esc(r.name):'<button type="button" aria-haspopup="dialog" class="archive-preview" data-preview-index="'+i+'" aria-label="查看 '+esc(r.name)+' 的权限和 AK">'+esc(r.name)+'</button>';
    return '<article class="archive-row"><div>'+title+'<small>UID '+esc(r.uid)+'</small></div>'+(groups?'<div>'+(usageLabels[r.usage]||'尚未指定')+'</div>':keyList(r.keys))+
     '<div><span class="archive-cell-label">归属　</span>'+(r.owner?esc(r.owner):'<span class="archive-pending">待绑定</span>')+(groups||!r.usage?'':'<small>'+usageLabels[r.usage]+'</small>')+'</div><div class="archive-actions">'+viewGroup+(rename?'<button class="secondary" data-rename-index="'+i+'">'+(groups?'改组名':'改登录名')+'</button>':action)+'</div></article>';
   }).join('')||'<p class="archive-empty muted">'+(q?'没有匹配的云身份':mode==='todo'?'当前没有待绑定的云身份':'暂无云身份')+'</p>';
  }
  search.oninput=draw;
  box.querySelector('[data-refresh-inventory]').onclick=refresh;
  box.querySelectorAll('[data-kind]').forEach(b=>b.onclick=()=>{mode=b.dataset.kind;draw()});
  list.onclick=e=>{
   const btn=e.target.closest('[data-bind-index]');
   if(btn)archiveForm(rows[Number(btn.dataset.bindIndex)]);
   const rename=e.target.closest('[data-rename-index]');
   if(rename)renameForm(rows[Number(rename.dataset.renameIndex)]);
   const preview=e.target.closest('[data-preview-index]');
   if(preview)previewAccount(rows[Number(preview.dataset.previewIndex)]);
  };
  draw();
 }
 function accountKeys(keys){
  if(!keys)return '<p class="warning" role="status">AK 清单未核实，无法确认是否有密钥。</p>';
  if(!keys.length)return '';
  return '<section class="account-keys"><h3>关联 AK <small>'+keys.length+' 把</small></h3>'+keys.map(k=>{
   const at=Date.parse(k.created),active=k.status==='Active';
   return '<div><strong>'+escapeHtml(k.masked)+'</strong>'+chip(active?'启用':'停用',active?'good':'')+
    (Number.isFinite(at)?'<small>创建于 '+timelineTimeFormat.format(at).slice(0,16)+'（北京时间）</small>':'')+'</div>';
  }).join('')+'</section>';
 }
 function inventoryPolicies(data){
  const {sources}=data;
  const cards=sources.flatMap(source=>source.policies.map(p=>{
   const origin=source.group?'继承自 '+source.group:'直接授权';
   const rows=values(p.document?.Statement);
   if(!rows.length)return auditTiles(p,origin);
   const system=p.key.startsWith('System/'),name=p.key.slice(p.key.indexOf('/')+1);
   return policyTile({rows,k:system?name:undefined},{
    key:p.key,heading:system?undefined:name,status:system?'系统策略':'自定义策略',source:origin,showJson:false
   });
  }));
  const warning=sources.some(s=>s.complete===false)?'<p class="warning">授权清单未核实</p>':'';
  return warning+(cards.length?'<div class="grant-grid">'+cards.join('')+'</div>':'<p class="muted">暂无授权策略</p>')+auditPolicies(data);
 }
 async function previewAccount(item,readOnly=false){
  const esc=escapeHtml;
  openDialog(esc(item.name),'<div class="group-overview" data-account-preview></div>',{wide:true});
  const box=dialog.querySelector('[data-account-preview]'),finish=loadingPolicies();
  try{
   const params=new URLSearchParams({uid:item.uid,name:item.name,source:item.company?'company':'test'});
   const data=await api('/api/ram/archived?'+params);
   if(!box.isConnected)return;
   box.innerHTML='<div><small>'+(item.company?'公司阿里云':cloudLabel())+'　UID '+esc(item.uid)+'</small>'+
    '<p>当前归属　'+esc(item.owner||'未绑定')+'</p></div>'+
    accountKeys(data.account.keys)+data.warnings.map(w=>'<p class="warning" role="status">'+esc(w)+'</p>').join('')+
    '<section data-direct><h3>账号权限</h3>'+inventoryPolicies(data)+'</section>';
   if(!readOnly&&!item.owner&&!item.warning&&data.account.keySet){
    const b=document.createElement('button');b.type='button';b.className='primary';b.textContent=item.company?'绑定归属':'同步到平台';
    b.onclick=()=>archiveForm(data.account);box.append(b);
   }
  }catch(err){
   box.innerHTML='<p class="warning" role="alert">'+esc(err.message)+'</p>';
  }finally{finish()}
 }
 const usageLabels={shared:'共享 RAM',sharedAk:'共享 AK',memberRam:'个人 RAM',memberAk:'个人 AK',projectRam:'项目 RAM',projectAk:'项目 AK'};
 function renameForm(item){
  const label=item.group?'组名':'登录名';
  const prefix={shared:'team-ram',sharedAk:'team-ak',memberRam:'member-ram',memberAk:'member-ak',projectRam:'project-ram',projectAk:'project-ak'}[item.usage];
  const initial=item.managed&&prefix?'safe-'+prefix+'-':'';
  openDialog('修改'+label,'<form class="rule"><label>当前'+label+'<input readonly value="'+escapeHtml(item.name)+'"></label>'+
   '<label>新'+label+'<input name="next" required maxlength="64" autocomplete="off" value="'+initial+'"></label>'+
   '<small>'+(initial?'请保留 '+initial+' 前缀。':'')+'保留原身份、成员关系、权限和凭证。'+(item.group?'':'控制台登录时请使用新名称。')+'</small>'+
   roleProof()+'<p class="form-result" role="alert"></p>'+accessActions('<button class="primary">确认修改</button>')+'</form>');
  const form=dialog.querySelector('form');
  form.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   const {uid,name,keySet}=item;
   send(item.group?'renameCloudTeam':'renameRam',{uid,name,keySet,newName:form.elements.next.value.trim()},form);
  };
 }
 function newTeamFields(binding=false){
  const owners=state.teamDirectory.filter(m=>m.supported);
  return '<fieldset class="rule" data-new-team><label>项目组名称<input name="teamName" required maxlength="64"></label>'+
   '<label>项目负责人'+(binding?'（可选）':'')+'<select name="leader"'+(binding?'':' required')+'><option value="">'+(binding?'暂不指定':owners.length?'请选择负责人':'暂无符合条件的负责人')+'</option>'+
   owners.map(m=>'<option value="'+escapeHtml(m.login)+'">'+escapeHtml(m.name+' ('+m.login+')')+'</option>').join('')+'</select></label>'+
   '<small>'+(binding?'可稍后在「全部组」中指定负责人。':'负责人可在入组后开通个人 RAM 或 AK。')+'</small><label>项目用途<textarea name="purpose" required rows="2" maxlength="500"></textarea></label></fieldset>';
 }
 function teamInput(f){
  return {name:f.elements.teamName.value.trim(),owner:f.elements.leader.value,purpose:f.elements.purpose.value.trim()};
 }
 function createIdentityForm(team){
  const options=team?['shared','sharedAk','projectRam','projectAk']:['memberRam','memberAk'];
  openDialog(team?'新建项目组':'新建工作台成员','<form class="rule">'+(team?newTeamFields():newMemberFields())+
   '<label>创建后继续<select name="follow"><option value="">仅创建'+(team?'项目组':'成员')+'</option>'+
   options.map(k=>'<option value="'+k+'">'+(k.startsWith('shared')?'配置':'开通')+usageLabels[k]+'</option>').join('')+'</select></label>'+
   '<small>云权限需另行确认，取消授权会保留已创建的'+(team?'项目组':'成员')+'。</small>'+
   roleProof()+'<p class="form-result" role="alert"></p>'+accessActions('<button class="primary">确认创建</button>')+'</form>');
  const f=dialog.querySelector('form');
  f.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   const data=team?{newTeam:teamInput(f)}:{newMember:memberInput(f)},op=f.elements.follow.value;
   f.afterCreate=()=>{
    if(!op)return;
    if(!team){
     const member=state.teamDirectory.find(m=>m.login===data.newMember.login);
     if(member)return programForm([],null,null,op==='memberRam',member);
    }else{
     const base=ossRequests.find(g=>g.name===data.newTeam.name&&g.status==='已批准'&&!g.personal);
     if(base)return op.startsWith('shared')?teamForm(op,base):programForm([base],null,null,op==='projectRam');
    }
    notify('创建成功，请刷新后再配置云权限');
   };
   send(team?'createTeam':'createMember',data,f);
  };
 }
 function archiveForm(item){
  const esc=escapeHtml;
  openDialog(item.company?'绑定公司账号归属':'同步到平台 · 绑定归属','<form class="rule" id="ram-archive"><div><h3>'+esc(item.name)+'</h3><small>UID '+esc(item.uid)+'</small></div>'+
   (item.group?'':keyList(item.keys))+'<p class="muted">仅登记归属和用途。保留原权限与成员，不补发口令或 AK，不自动授权。绑定后，删除项目或选择删除人员及全部权限会回收相应云身份。</p>'+
   '<label>归属类型<select name="kind">'+(item.group?'':'<option value="member">已有成员</option><option value="new">新建成员</option>')+
   '<option value="root">已有项目组</option><option value="newTeam">新建项目组</option></select></label>'+
   '<label><span data-owner-label></span><select name="owner" required></select></label>'+(item.group?'':newMemberFields())+newTeamFields(true)+
   '<label>绑定用途<select name="usage" required></select></label>'+
   roleProof()+'<p class="form-result" role="alert"></p>'+accessActions('<button class="primary">确认绑定</button>')+'</form>');
  const f=dialog.querySelector('#ram-archive');
  function choices(){
   const kind=f.elements.kind.value,project=kind==='root'||kind==='newTeam',create=kind==='new'||kind==='newTeam';
   for(const fields of f.querySelectorAll('fieldset'))fields.disabled=fields.hidden=kind!==(fields.hasAttribute('data-new-member')?'new':'newTeam');
   f.elements.owner.closest('label').hidden=f.elements.owner.disabled=create;
   f.querySelector('.primary').textContent=create?'创建并绑定':'确认绑定';
   f.querySelector('[data-owner-label]').textContent=project?'所属项目':'所属成员';
   const owners=project?state.groupDirectory.map(x=>[x.root,x.name+' (#'+x.root+')']):state.teamDirectory.filter(x=>x.supported).map(x=>[x.login,x.name+' ('+x.login+')']);
   f.elements.owner.replaceChildren(new Option(owners.length?'请选择':'暂无可绑定对象',''),...owners.map(([v,t])=>new Option(t,v)));
   const types=item.group?['shared','sharedAk']:project?['projectRam','projectAk']:['memberRam','memberAk'];
   f.elements.usage.replaceChildren(new Option('请选择用途',''),...types.filter(k=>item.group||!k.endsWith('Ak')||item.keys?.length).map(k=>new Option(usageLabels[k],k)));
  }
  f.elements.kind.onchange=choices;choices();
  f.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   const {uid,name,keySet}=item,value=f.elements.owner.value,kind=f.elements.kind.value;
   const owner=kind==='new'?{newMember:memberInput(f)}:kind==='newTeam'?{newTeam:teamInput(f)}:kind==='root'?{root:Number(value)}:{member:value};
   send(item.group?'bindCloudTeam':item.company?'archiveCompanyRam':'archiveRam',{uid,name,keySet,usage:f.elements.usage.value,...owner},f);
  };
 }
 function newMemberFields(){
  return '<fieldset class="rule" data-new-member><label>工作台登录名<input required name="login" autocomplete="off" pattern="[a-z][a-z0-9\\-]{1,31}" placeholder="小写字母开头，可用数字和短横线"></label><label>显示名称<input name="displayName" maxlength="48" required></label><label>初始密码<input type="password" name="initial" minlength="8" maxlength="128" required autocomplete="new-password"></label><small>普通成员 · 首次登录须修改密码。不会创建云账号。</small></fieldset>';
 }
 function memberInput(f){
  return {login:f.elements.login.value.trim(),displayName:f.elements.displayName.value.trim(),password:f.elements.initial.value};
 }
 function importedClick(e){
  const b=e.target.closest('[data-import-view],[data-import-change],[data-import-review]');
  if(!b)return;
  const r=state.importedChanges.find(x=>x.id===Number(b.dataset.importReview));
  const item=importByUid(r?.uid||b.dataset.importView||b.dataset.importChange);
  if(r&&r.status!=='待审批')return viewApplication(permissionItem(r,'imported'));
  if(item)importedDetail(item,!!b.dataset.importChange||!!r,r,false,item.keys?.[b.dataset.keyIndex]);
  else notify('归属已变化，请刷新页面');
 }
 app.addEventListener('click',e=>{
  const action=e.target.closest('[data-identity-review],[data-remove-review],[data-create-member],[data-create-team]');
  if(action&&state.role==='cto'){
   if(action.dataset.identityReview)return identityReview(state.identityRemovals.find(x=>x.id===Number(action.dataset.identityReview)));
   if(action.dataset.removeReview)return removalReview(state.removals.find(x=>x.id===Number(action.dataset.removeReview)));
   createIdentityForm(action.hasAttribute('data-create-team'));
   return;
  }
  const tab=e.target.closest('[data-archive-tab]');
  if(tab){state.accessTab=tab.dataset.archiveTab;render();return}
  importedClick(e);
 });
 dialog.addEventListener('click',importedClick);
 const multipleBoundKeys=(item,data)=>['memberAk','projectAk'].includes(item.usage)&&
  (data.account.keys.length>1||item.keys?.length>1);
 const vaultScope='每个 RAM 只能托管一份凭据，下载的密钥可能与所选 AK 不同。';
 function boundCredential(item,data,op){
  const key=!boundIdentity(item).console,store=op==='store',download=op==='download';
  const title=store?'导入已有凭据':download?'验密下载':'设置可见成员';
  const group=!store&&!download&&ossRequests.find(r=>r.root===item.root&&r.status==='已批准'&&latestGrant(r)===r);
  const login=id=>state.teamDirectory.find(m=>m.id===id)?.login;
  const roster=group&&{leaders:owners(group).map(login),participants:group.ids.map(login)};
  openDialog(title,'<form class="rule" data-vault><h3>'+escapeHtml(item.name)+'</h3>'+
   (multipleBoundKeys(item,data)?'<p class="warning">'+vaultScope+'</p>':'')+
   (store?'<p>仅保存现有凭据，不重置云端密码或密钥。请核对内容，平台无法验证原密码或 Secret。重新导入将替换原记录并恢复默认下载范围。</p>'+
    (key?'<label>AccessKey ID<input name="accessKeyId" autocomplete="off" required maxlength="128"></label>':'')+
    '<label>'+(key?'AccessKey Secret':'RAM 登录密码')+'<input type="password" autocomplete="new-password" required maxlength="256" name="secret"></label>':
    download?'<p>下载的 JSON 文件未加密，请妥善保管。</p>':viewerPicker(roster,data.viewers,key?'项目 AK':'项目 RAM'))+
   roleProof()+'<p role="alert" class="form-result"></p>'+accessActions('<button class="primary">'+title+'</button>')+'</form>');
  const form=dialog.querySelector('[data-vault]');
  form.onsubmit=async e=>{
   e.preventDefault();e.stopPropagation();
   const submit=form.querySelector('.primary');
   if(submit.disabled)return;
   const payload={uid:item.uid,revision:data.account.revision,op,proof:form.querySelector('[data-proof]').value};
   if(store){
    payload.secret=form.elements.secret.value;
    if(key)payload.accessKeyId=form.elements.accessKeyId.value.trim();
   }else if(!download){
    payload.viewers=readViewers(form);
    if(!payload.viewers)return;
   }
   form.querySelectorAll('input[type=password]').forEach(field=>field.value='');
   submit.disabled=true;
   try{
    const r=await postLive('/api/ram/bound-credential',payload);
    if(!form.isConnected)return;
    if(download){
     downloadCredentials(key?'ak':'ram',key?{AccessKeyId:r.id,AccessKeySecret:r.secret}:{login:r.id,password:r.secret});
     returnDialog();
    }else{
     closeDialog();notify(store?'凭据已加密保存':'已更新下载范围','good');
    }
   }catch(err){form.querySelector('.form-result').textContent=err.message}
   finally{submit.disabled=false}
  };
 }
 async function importedDetail(item,edit,review,replace=false,selected){
  const esc=escapeHtml;
  const linked=item.linkedGroup;
  const title=linked?usageLabels[item.usage]+'权限':item.root?(item.usage==='projectAk'?'项目专用 AK':'项目专用 RAM 账号'):(item.usage==='memberAk'?'个人 AK':'个人 RAM');
  openDialog(edit?(review?'审批':'')+title+'权限变更':title,
   '<form class="rule" id="imported-account">'+(edit?'<h3>'+esc(item.name)+'</h3><small>UID '+esc(linked?item.uid.slice(6):item.uid)+'　归属 '+esc(item.owner||'未绑定')+'</small>':'')+
   (review?'<p>申请人　'+esc(nameOf(review.applicant))+'</p><p>申请原因　'+esc(review.reason)+'</p>':'')+
   '<div data-bound></div><div data-additions></div>'+(edit?ramFooter(review,state.role==='cto'):'')+'</form>',{wide:true,replace});
  const f=dialog.querySelector('#imported-account'),area=f.querySelector('[data-bound]'),finish=loadingPolicies();
  if(item.deliveryBatch)f.instanceTag=[groupTag(item)];
  const removed=new Set(review?.requestedRemove||[]);
  let read,stamp;
  f.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   if(!edit)return;
   const approve=e.submitter?.value!=='reject',reason=f.elements.reason.value.trim(),result=f.querySelector('.form-result');
   if(!reason)return result.textContent='请填写原因或意见。';
   if(!approve&&review)return send('importedReview',{id:review.id,approve:false,note:reason},f);
   if(!read||f.querySelector('.primary').disabled)return;
   const document=read();
   if(!document)return;
   if(!removed.size&&!document.Statement.length)return result.textContent='请选择移除的策略或添加权限。';
   if(linked&&!confirm('确认变更云用户组「'+item.name+'」的权限？所有云端成员都会受影响，包括未在工作台登记的成员。成员名单保持不变。'))return;
   const payload={document,remove:[...removed],policies:new FormData(f).getAll('policy')};
   if(review)return send('importedReview',{...payload,id:review.id,approve:true,note:reason},f);
   send('imported',{...payload,uid:item.uid,reason,stamp},f);
  };
  try{
   const [data,catalog]=await Promise.all([api('/api/ram/archived?uid='+encodeURIComponent(item.uid)+(item.company?'&source=company':'')),edit?api('/api/ram/policies'):null]);
   stamp=data.stamp;
   const stale=review&&review.stamp!==stamp;
   if(edit)for(const source of data.sources)source.policies=source.policies.filter(p=>!p.registeredDocument||p.status!=='missing');
   const [direct,...groups]=data.sources;
   if(review)direct.policies=review.original;
   await prepareAuditCards(data.sources,item.company);
   const impact=linked?'<p class="warning">权限变更影响该组全部 '+Number(data.memberCount)+' 名云端成员，包括平台外成员。不会增删成员。</p>':'';
   if(linked&&!edit){
    const pending=importPending(item.uid);
    area.innerHTML='<h3>'+esc(item.name)+'</h3><p>'+esc(item.owner)+'　云端成员 '+Number(data.memberCount)+' 人</p>'+
     (pending?'<p>权限变更待审批</p>':data.canApply&&!data.warnings.length?'<button class="secondary" type="button" data-import-change="'+esc(item.uid)+'">'+(state.role==='cto'?'编辑权限':'申请权限变更')+'</button>':'')+
     '<section class="ram-audit" data-direct></section>';
    const box=area.querySelector('[data-direct]');
    renderAudit(box,{...data,external:true,linkedGroup:true},false);
    box.querySelector('[data-recheck]').onclick=()=>importedDetail(item,false,null,true);
    return;
   }
   if(!edit){
    const keys=data.account.keys;
    const matches=selected?keys.filter(k=>k.masked===selected.masked&&k.created===selected.created):[];
    const multi=multipleBoundKeys(item,data);
    const current=boundIdentity({...item,...data.account},matches[0]);
    const changed=selected&&matches.length!==1;
    const keyAccount=!item.company&&['memberAk','projectAk'].includes(item.usage);
    const choose=keyAccount&&!selected&&keys.length>1;
    const change=item.canApply&&!importPending(item.uid)?'<button type="button" class="secondary" data-import-change="'+esc(item.uid)+'">'+(state.role==='cto'?'编辑权限':'申请权限变更')+'</button>':'';
    area.innerHTML=(choose?'<label>选择 AK<select data-key-select><option value="">请选择要核对的 AK</option>'+
     keys.map((key,i)=>'<option value="'+i+'">'+esc(key.masked)+'　'+keyTime(key.created)+' 创建</option>').join('')+'</select></label>':
     changed?'<p class="warning">无法唯一核对所选 AK，请核对所属 RAM 的最新密钥清单。</p>'+keyList(keys):identitySummary(current,edit?title:'账号信息'))+
     (multi?'<p class="muted">同一账号的 AK 共用权限。删除整个 RAM 账号会同时删除全部关联 AK。</p>'+
      (item.company?'':'<p class="warning">'+vaultScope+'</p>')+
      '<details data-ram-actions><summary>管理所属 RAM 账号</summary>':'')+
     '<div class="oss-buttons">'+change+
     (!item.company&&state.role==='cto'?'<button type="button" class="secondary" data-vault-op="store">'+(data.stored?'重新导入凭据':'导入已有凭据')+'</button>':'')+
     (data.reader&&(current.console||state.role!=='cto')?'<button class="secondary" type="button" data-vault-op="download" '+(data.stored?'':'disabled')+'>'+(multi?'验密下载账号托管凭据':'验密下载')+'</button>':'')+
     (data.manager&&data.stored?'<button class="secondary" type="button" data-vault-op="visibility">设置可见成员</button>':'')+
     (item.company?'':removeIdentityButton('bound',item.uid,item.name))+'</div>'+
     (item.company?'<p class="muted">公司只读</p>':data.stored?'<small>凭据已托管</small>':'<small>尚未托管，请联系 CTO 导入已有凭据。</small>')+
     (multi?'</details>':'')+
     (!changed&&keys.length?'<details><summary>关联 AK（'+keys.length+'）</summary>'+keyList(keys)+'</details>':'')+
     '<section class="ram-audit" data-direct></section>';
    area.querySelectorAll('[data-vault-op]').forEach(b=>b.onclick=()=>boundCredential(item,data,b.dataset.vaultOp));
    const box=area.querySelector('[data-direct]');
    const chosen=selected?matches[0]:keys.length===1?keys[0]:null;
    if(!item.company&&!changed&&item.canApply&&(item.usage==='projectRam'||item.usage==='projectAk'&&chosen)){
     const team=ossRequests.find(x=>x.root===item.root&&x.status==='已批准'&&latestGrant(x)===x);
     projectRemovalButton(area,team,{kind:'bound',ref:item.uid,console:item.usage==='projectRam',
      ...(item.usage==='projectAk'?{masked:chosen.masked,keyCreated:chosen.created||''}:{})},box);
    }
    if(choose)area.querySelector('[data-key-select]').onchange=e=>{
     const key=keys[e.target.value];
     if(key)importedDetail(item,false,null,true,key);
    };
    if(!item.company&&current.console&&!keyAccount&&(state.role==='cto'||data.reader&&data.stored))
     loginActivity(box,{kind:'bound',ref:item.uid,revision:data.account.revision});
    if(keyAccount&&!changed){
     const key=selected?matches[0]:keys.length===1?keys[0]:null;
     if(key)keyCard(box,item.name,{kind:'bound',ref:item.uid,revision:data.account.revision,masked:key.masked,created:key.created});
    }
    renderAudit(box,{...data,external:true},false);
    box.querySelector('[data-recheck]').onclick=()=>importedDetail(item,false,null,true,selected);
    return;
   }
   const editable=!stale&&!data.warnings.length&&(!linked||data.canApply);
   area.innerHTML=(linked?impact:'<h3>关联 AK</h3>'+keyList(review?.keys||data.account.keys)+
    (item.company?'<p class="muted">公司阿里云 · 只读</p>':'<p class="muted">权限变更影响该 RAM 用户及所有 AK。移除只解除该用户的策略绑定。</p>'))+
    (stale?'<p class="warning">云端授权、成员或 AK 已变化，请驳回后重新申请。以下为申请时的直接授权。</p>':'')+
    data.warnings.map(w=>'<p role="alert">'+esc(w)+'</p>').join('')+
    '<h3>'+(linked?'云组权限':'账号权限')+'</h3><div data-direct></div>';
   const list=area.querySelector('[data-direct]');
   function draw(){
    const sources=[{...direct,policies:direct.policies.map(p=>removed.has(p.key)?{...p,detaching:true}:p)},...groups];
    list.innerHTML=auditCards(sources)+'<h3>直接授权策略</h3>'+(direct.policies.map((p,i)=>'<section class="archive-policy '+(removed.has(p.key)?'removed':'')+'"><div class="between"><strong>'+
     (removed.has(p.key)?'待移除　':'')+esc(p.key)+'</strong>'+(editable?'<button type="button" class="secondary" data-detach="'+i+'">'+(removed.has(p.key)?'恢复':'移除')+'</button>':'')+
     '</div></section>').join('')||'<p class="muted">暂无直接授权</p>')+auditPolicies(data,linked);
   }
   draw();
   list.onclick=e=>{
    const btn=e.target.closest('[data-detach]');if(!btn)return;
    const key=direct.policies[Number(btn.dataset.detach)].key;
    if(!removed.delete(key))removed.add(key);
    draw();
   };
   if(editable){
    const additions=f.querySelector('[data-additions]');
    additions.innerHTML='<h3>新增权限</h3><div data-picker></div>';
    catalog.groupBase={Version:'1',Statement:[]};
    read=await cardForm(f,additions.querySelector('[data-picker]'),catalog,review?{...review,before:[]}:null,'policy');
    if(linked)f.querySelector('[data-no-overwrite]').closest('label').hidden=true;
   }
  }catch(err){area.textContent=err.message}finally{finish()}
 }
 function ctoLog(box){
  const button=box.querySelector('button'),status=box.querySelector('[role=status]');
  const actions={'credential-store':'导入凭据','credential-download':'验密下载','credential-visibility':'设置可见成员',deleteIdentity:'删除人员或云账号',registerGrants:'同步云端授权到平台',syncTeam:'权限同步',createTeam:'创建项目组',renameTeam:'修改项目组名称',bindCloudTeam:'绑定云用户组',renameCloudTeam:'修改云用户组名称',renameRam:'修改 RAM 登录名',createMember:'新建成员',archiveRam:'归属云账号',directRam:'创建个人 RAM 并授权',personal:'个人 RAM 权限变更',personalReview:'审批个人 RAM 权限',accountReview:'审批个人账号',team:'变更共享 RAM 权限',ossReview:'审批组权限',sharedAk:'变更共享 AK 权限',sharedAkReview:'审批共享 AK 权限',workload:'变更服务角色',workloadReview:'审批服务角色',imported:'变更归档账号权限',importedReview:'审批归档账号权限',tagReview:'审批标签',ecsGroupReview:'审批资源组授权','program-approve':'下发程序身份','program-reject':'驳回程序身份','program-disable':'停用程序身份','program-delete':'删除程序身份',sessionIssued:'下发临时会话'};
  function row(e){
   const label=e.membership?'组人员变更':e.action==='program-approve'?(e.targetKey?'变更':'创建')+(e.root?'项目':'个人')+(e.console?'账号':' AK'):actions[e.action]||e.action;
   const target=[...new Set([e.project,e.displayName,e.ramName||e.name||e.account,e.masked,e.member||e.applicant,e.target].filter(Boolean))].join(' · ');
   const lines=[e.note||e.reason||e.purpose];
   if(e.action==='renameTeam'&&e.note&&e.purpose)lines.push(e.purpose);
   if(e.membership)lines.push(...rosterLines(e));
   return '<article class="row"><div class="between"><strong>'+escapeHtml(label)+' · '+escapeHtml(e.status||'已记录')+'</strong><small>'+timelineTimeFormat.format(new Date(e.at))+'</small></div><p>'+escapeHtml(target)+'</p><small>操作人 '+escapeHtml((aliases[e.actor]||e.actor)+' ('+e.actor+')')+' · #'+e.seq+'</small>'+lines.filter(Boolean).map(s=>'<p>'+escapeHtml(s)+'</p>').join('')+'</article>';
  }
  let before='';
  button.onclick=async()=>{
   button.hidden=true;button.textContent='加载更多';status.textContent='正在读取操作记录…';
   try{
    const events=await api('/api/cto/events'+(before?'?before='+before:''));
    box.querySelector('[data-entries]').insertAdjacentHTML('beforeend',events.slice(0,50).map(row).join(''));
    status.textContent=!before&&!events.length?'暂无操作记录':'';
    if(events.length>50){before=events[49].seq;button.hidden=false}
   }catch(err){status.textContent=err.message;button.hidden=false;button.textContent='重试'}
  };
  button.onclick();
 }
 function resolveExecution(job){
  openDialog('核对云端执行结果','<form class="rule" data-local-only="true">'+
   '<p>'+escapeHtml(job.subject)+' · '+escapeHtml(job.task)+'</p>'+
   '<label>核对依据<textarea required maxlength="1000" name="evidence" placeholder="记录核对的资源、回执及恢复结果。请勿填写密码或密钥。"></textarea></label>'+
   '<label><input type="checkbox" required name="restored"> 已在云端逐项核对，确认与系统记录一致，必要时已恢复原状</label>'+
   '<label>本人工作台密码<input required type="password" data-proof autocomplete="current-password"></label>'+
   '<p>仅解除暂停并记录依据，不会重试原操作。</p><p class="form-result"></p><button class="primary">确认解除暂停</button></form>');
  const form=dialog.querySelector('form');
  form.onsubmit=event=>{
   event.preventDefault();
   send('resolveExecution',{task:job.task,evidence:form.elements.evidence.value.trim(),restored:form.elements.restored.checked},form);
  };
 }
 // The inventory establishes ownership. Only the current account's cloud documents establish grants.
 // An empty baseline is valid. A missing expected membership or policy is reported separately.
 const accountIssues=report=>(report?.issues||[]).filter(s=>s!=='未发现通过用户组继承的业务权限');
 function projectKeyDetail(key,r,readOnly){
  const consoleMode=!!key.console,title=consoleMode?'项目专用 RAM 账号':'项目专用 AK';
  const changes=state.programKeys.filter(k=>k.targetKey===key.id);
  openDialog(escapeHtml(key.masked||key.name||title),'<div data-account-detail></div>',{wide:true});
  const detail=dialog.querySelector('[data-account-detail]');
  detail.append(keyPanel([key],{group:r,consoleMode,readOnly}));
  if(!readOnly&&!key.targetKey&&!key.batch&&!key.sharedDelivery&&['Active','Inactive'].includes(key.keyState))
   projectRemovalButton(detail,r,{kind:'program',ref:String(key.id),console:consoleMode,...(consoleMode?{}:{masked:key.masked})});
  if(key.keyState){
   const scope=document.createElement('section');
   detail.append(scope);
   keyDetails(scope,null,key);
  }
  if(changes.length){
   const history=document.createElement('details');
   history.innerHTML='<summary>权限变更记录（'+changes.length+'）</summary>';
   history.open=changes.some(k=>k.status==='待审批');
   history.append(keyPanel(changes,{group:r,consoleMode,readOnly}));
   detail.append(history);
  }
 }
 function jumpToAccount(user){
  const stale=()=>openDialog('账号信息已变化','<p>请重新核对后再前往账号。</p>');
  const item=user.imported?importByUid(user.uid):null;
  const key=state.programKeys.find(k=>!k.targetKey&&'program-'+k.id===user.ref&&['Active','Inactive'].includes(k.keyState));
  const ram=ramAccounts.find(a=>a.active&&a.id===user.ref);
  const account=item||key||ram;
  if(!account){
   if(user.imported||user.ref||user.owner)return stale();
   state.accessTab='inventory';
   setDemoRoute('access');
   return previewAccount(user);
  }
  if(account.name!==user.name||item&&item.usage!==user.usage)return stale();
  const group=account.root&&currentProjects().find(r=>r.root===account.root);
  if(account.root&&!group)return stale();
  if(!group){
   const person=ram?.person??teamIds.indexOf(state.teamDirectory.find(m=>m.login===(item?.member||key?.applicant))?.id);
   if(person<0)return stale();
   state.person=person;
   state.query='';
  }
  state.accessTab=group?'groups':'people';
  setDemoRoute('access');
  if(item)return importedDetail(item,false);
  if(ram)return openAccessDetail(ram.id);
  if(group)return projectKeyDetail(key,group,!owners(group).length);
  personalKeyDetail(key);
 }
 function accountAlertRow(user){
  const {report,resources,level,reasons}=user;
  const button=document.createElement('button'),esc=escapeHtml;
  const label=[user.owner||'未归属',usageLabels[user.usage]||'RAM 用户'].join(' · ');
  button.type='button';button.className='dashboard-row';button.setAttribute('aria-haspopup','dialog');
  button.innerHTML='<span class="dashboard-row-main"><strong>'+esc(label)+'</strong><small>'+esc(user.name)+'</small></span>'+
   '<span class="account-reasons">'+reasons.map(esc).join(' · ')+'</span>'+
   '<span class="dashboard-row-end">'+chip(level,level==='异常'?'warn':'')+'<small>查看 ›</small></span>';
  button.onclick=()=>{
   if(!report)return previewAccount(user,true);
   openDialog(esc(user.name),'<div class="stack"><div><strong>'+esc(label)+'</strong><br><small>'+esc(report.at)+' 核对（北京时间）</small></div>'+
    '<p class="warning">'+reasons.map(esc).join('<br>')+'</p>'+
    auditPolicies(report)+(resources.length?'<section><h3>资源组直接授权</h3>'+resources.map(p=>'<p>'+esc(p.resourceGroup)+'</p>'+
     auditTiles(p,p.resourceGroup)+auditDifference(p)).join('')+'</section>':'')+'</div>',
    {wide:true});
   const actions=document.createElement('div');
   actions.className='oss-buttons';
   if(user.ref&&resources.some(p=>p.status==='extra')){
    const button=document.createElement('button');
    button.type='button';button.className='secondary';button.textContent='核对资源组授权';
    button.onclick=()=>resourceGroups(user.ref);
    actions.append(button);
   }
   if(report.sources.some(s=>s.membership==='extra'||s.policies.some(p=>p.status==='extra'))){
    const button=document.createElement('button');
    button.type='button';button.className='secondary';button.textContent='同步到平台';
    button.onclick=async()=>{
     button.disabled=true;
     try{
      const id=encodeURIComponent(user.imported?user.uid:user.ref);
      const latest=await api((user.imported?'/api/ram/archived?uid=':'/api/ram/reconciliation?account=')+id);
      if(!button.isConnected)return;
      if(!latest.registration||latest.registration.name!==user.name)return notify('账号已变化或暂无可同步授权，请重新核对','bad');
      registerDialog(latest.registration,closeDialog);
     }catch(error){notify(error.message,'bad')}
     finally{button.disabled=false}
    };
    actions.append(button);
   }
   if(actions.childElementCount)dialog.querySelector('.stack').append(actions);
  };
  const row=document.createElement('div'),jump=document.createElement('button');
  jump.type='button';jump.className='secondary';jump.dataset.alertJump='';
  jump.textContent='前往账号';jump.setAttribute('aria-label','前往账号 '+user.name);
  jump.onclick=()=>jumpToAccount(user);
  row.append(button,jump);
  return row;
 }
 let alertRead;
 function accountAlerts(){
  const panel=document.createElement('section');
  panel.className='panel';panel.dataset.accountAlerts='';
  panel.innerHTML='<div class="head"><h2>异常账号</h2><button type="button" class="secondary" disabled>重新核对</button></div>'+
   '<p class="muted" role="status">正在读取上次结果…</p><div data-findings></div>';
  app.querySelector('.intro').after(panel);
  const button=panel.querySelector('button'),status=panel.querySelector('[role=status]'),rows=panel.querySelector('[data-findings]');
  function show(s){
   button.disabled=!state.connected||s.running;
   const prefix=!state.connected?cloudLabel()+'未连接。':s.running?'正在后台核对。':s.failed?'最近一次核对未完成。':'';
   status.textContent=prefix+(s.at?'上次完成于 '+s.at+'（北京时间） · 共 '+s.total+' 个账号 · '+
    (s.count?s.count+' 个需关注':s.total?'未发现异常':'没有可核对的账号'):'暂无已完成的核对结果。');
  }
  panel.reload=async()=>{
   alertRead?.abort();
   alertRead=new AbortController();
   const {signal}=alertRead;
   try{
    const data=await api('/api/ram/account-alerts',{signal:AbortSignal.any([signal,AbortSignal.timeout(15000)])});
    if(signal.aborted)return;
    rows.replaceChildren(...data.rows.map(accountAlertRow));
    panel.onFindings?.(data.rows);
    show(data.status);
    state.accountAlerts=data.status;
    navigationCounts();
   }catch(e){
    if(signal.aborted)return;
    status.textContent='读取核对结果失败，请稍后重试。';
    button.disabled=!state.connected;
   }
  };
  button.onclick=async()=>{
   button.disabled=true;
   try{
    const result=await postLive('/api/ram/account-alerts',{});
    if(!panel.isConnected)return;
    state.accountAlerts=result;
    show(result);
    if(!result.running)panel.reload();
   }catch(e){
    status.textContent='未能启动核对，请稍后重试。';
    button.disabled=false;
   }
  };
  panel.reload();
 }
 function companyDashboard(alertsOnly){
  const orders=developerDashboardProjects(),entries=visibleProjects();
  const issues=dashboardExceptions(orders,entries);
  const jobs=state.executions.filter(job=>job.state==='需核对');
  const total=issues.length+jobs.length;
  const section='<section class="panel"><div class="head"><h2>待核查事项</h2>'+chip(total+' 项',total?'warn':'')+'</div>'+
   jobs.map(job=>'<button class="dashboard-row" data-page="access" data-execution-link><span class="dashboard-row-main"><strong>'+escapeHtml(job.family+' · '+job.subject)+'</strong><small>'+escapeHtml(job.reason||job.state)+'</small></span><span>查看执行记录 ›</span></button>').join('')+
   issues.map(item=>'<button class="dashboard-row" '+item.target+'><span class="dashboard-row-main"><strong>'+escapeHtml(item.title)+'</strong><small>'+escapeHtml(item.reasons.join(' · '))+'</small></span><span>查看 ›</span></button>').join('')+
   (total?'':'<p class="muted">当前订单、交付及最近云端执行记录中暂无待核查项。</p>')+'</section>';
  if(alertsOnly)return intro('告警与通知','后台每小时核对一次账号权限。此处同时列出订单、交付和云端执行中的待核查事项。')+section;
  const recent=entries.slice().sort((a,b)=>(batchLastEvent(b.project)?.at||0)-(batchLastEvent(a.project)?.at||0)).slice(0,3);
  const counts=[['成员',state.teamDirectory.filter(m=>m.supported).length,'access'],['订单',orders.length,'projects'],['交付',entries.length,'delivery']];
  return intro('安全概览',cloudLabel()+(state.connected?'已连接':'未连接'))+
   '<div class="metrics">'+counts.map(([title,count,page])=>'<button class="metric" data-page="'+page+'"><h3>'+title+'</h3><strong>'+count+'</strong></button>').join('')+'</div>'+
   '<div class="grid"><div class="stack"><section class="panel" data-company-traffic><div class="head"><h2>OSS 账号流出量</h2>'+
   '<div class="traffic-actions"><select aria-label="OSS 流量时间范围" class="date-range-control">'+
   [1,6,24,168,720].map(h=>'<option value="'+h+'" '+(h===trafficHours?'selected':'')+'>最近 '+(h>24?h/24+' 天':h+' 小时')+'</option>').join('')+
   '</select> <button class="secondary">刷新</button></div></div><div role="status"></div><div data-traffic-chart></div></section>'+
   '<section class="panel"><div class="head"><h2>最近交付</h2><button data-page="delivery">查看全部</button></div>'+
   (recent.length?deliveryRows(recent):'<p class="muted">暂无交付记录。</p>')+'</section></div>'+section+'</div>';
 }
 let trafficHours=1,trafficRequest;
 async function refreshTraffic(panel){
  const button=panel.querySelector('button'),range=panel.querySelector('select');
  const status=panel.querySelector('[role=status]'),box=panel.querySelector('[data-traffic-chart]');
  if(!state.connected){
   panel.querySelector('.traffic-actions').hidden=true;
   status.textContent=cloudLabel()+'未连接，暂时无法查询公网和内网流出量。';
   return;
  }
  range.onchange=()=>{trafficHours=Number(range.value);box.replaceChildren();refreshTraffic(panel)};
  button.onclick=()=>refreshTraffic(panel);
  const request=trafficRequest=new AbortController();
  button.disabled=range.disabled=true;
  status.textContent='正在查询流量…';
  try{
   const url='/api/cloud/oss-metrics?hours='+trafficHours;
   const value=await api(url,{signal:AbortSignal.any([request.signal,AbortSignal.timeout(30000)])});
   if(!panel.isConnected||request.signal.aborted)return;
   status.textContent='';
   if(window.appleTraffic)return window.appleTraffic(box,value);
   const display=v=>Number.isFinite(v)?ossByteLabel(v):escapeHtml(v||'暂无可计量数据');
   const incomplete=Object.values(value.samples||{}).some(series=>series.includes(null)&&series.some(Number.isFinite));
   box.innerHTML=facts([['公网流出',display(value.UserInternetSend)],['内网流出',display(value.UserIntranetSend)]])+
    '<small>'+(incomplete?'部分时段缺少数据，仅汇总已返回读数。':'')+'查询至 '+timelineTimeFormat.format(value.through)+'（北京时间）</small>';
  }catch(err){
   if(!request.signal.aborted)status.textContent='流量查询失败，请重试。'+(box.childElementCount?'下方保留上次结果。':'')+err.message;
  }finally{button.disabled=range.disabled=false}
 }
 function livePanel(){
  alertRead?.abort();
  trafficRequest?.abort();
  if(state.role==='cto'&&state.page==='alerts')accountAlerts();
  const log=app.querySelector('[data-cto-events]');
  if(log&&state.role==='cto')ctoLog(log);
  if(state.role==='cto'&&state.page==='access'&&!app.querySelector('[data-executions]')){
   const box=document.createElement('details');
   box.className='panel section-space';box.dataset.executions='';
   const rows=state.executions||[];
   const issues=rows.filter(r=>r.state==='需核对'||r.state==='进行中');
   box.innerHTML='<summary>云端执行记录　最近 '+rows.length+' 条'+(issues.length?'　<span class="decision-rejected-text">需核对 '+issues.length+' 条</span>':'')+'</summary>'+
    rows.map(job=>'<details class="row"><summary>'+[job.started+' UTC',job.family,job.subject,job.state].map(escapeHtml).join('　')+'</summary>'+
    '<p>操作人 '+escapeHtml(job.actor)+'　关联业务 '+escapeHtml(job.request_ref)+'　执行编号 '+escapeHtml(job.task)+'</p>'+
    (job.reason?'<p class="decision-rejected-text">'+escapeHtml(job.reason)+'</p>':'')+
    '<ol>'+job.steps.map(s=>'<li>'+[s.at,s.op,s.target,s.request?'回执 '+s.request:'发起请求'].map(escapeHtml).join('　')+'</li>').join('')+'</ol>'+
    (job.resolution?'<p>核对人 '+escapeHtml(job.resolution.actor)+' · '+escapeHtml(job.resolution.at)+' · 原状态 '+escapeHtml(job.resolution.previous)+' · 未重试</p><p>'+escapeHtml(job.resolution.evidence)+'</p>':
     ['需核对','进行中'].includes(job.state)?'<button data-resolve="'+escapeHtml(job.task)+'">核对并解除暂停</button>':'')+'</details>').join('');
   box.querySelectorAll('[data-resolve]').forEach(btn=>btn.onclick=()=>resolveExecution(rows.find(r=>r.task===btn.dataset.resolve)));
   app.append(box);
  }
  const box=app.querySelector('[data-inventory]');
  if(box&&state.role==='cto')inventoryView(box);
  const cto=state.role==='cto';
  if(cto&&state.page==='overview'){
   const traffic=app.querySelector('[data-company-traffic]');
   if(traffic)refreshTraffic(traffic);
   const panel=document.createElement('section');
   panel.className='panel section-space';
   panel.innerHTML='<h2>地域实例查询</h2><form class="oss-buttons"><input aria-label="ECS 地域" placeholder="输入 ECS 地域 ID" '+(state.corporate?'':'value="cn-hangzhou"')+' required pattern="[a-z]{2}-[a-z0-9\\-]{2,28}"><button class="secondary">查询云端</button></form><p role="status">按地域查询 ECS 实例数，同时更新资源台账和账号流量。</p>';
   if(traffic)traffic.after(panel);
   else app.querySelector('.java-hint')?.after(panel);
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

 }
 function applications(){
  const items=[];
  for(const r of state.myApplications||[])items.push(permissionItem(r));
  for(const [idx,b] of projects.entries()){
   if(b.requesterId?b.requesterId===identity:b.requesterAccount===aliases[identity]){
    const status=b.everApproved?'已批准':b.status;
    items.push({type:'交付申请',title:b.title,status,at:b.timeline[0]?.at,idx,b});
   }
   for(const [i,x] of (b.akExtensions||[]).entries()){
    if(x.actorId?x.actorId!==identity:!x.actor?.endsWith(' · '+aliases[identity]))continue;
    items.push({type:'交付 AK 延期',title:b.title,status:x.status,idx,b,x,
     at:x.createdAt||b.timeline.filter(e=>e.label==='申请 AK 延期')[i]?.at});
   }
  }
  for(const it of items)it.pending=['待审批','待 CTO 审批'].includes(it.status);
  items.sort((a,b)=>Number(b.pending)-Number(a.pending)||(b.at||0)-(a.at||0)||(b.id||0)-(a.id||0));
  return items;
 }
 function myHistory(){
  const items=applications();
  return '<section id="permission-requests" class="panel section-space"><div class="head"><h2>我的申请</h2><small>待审批 '+items.filter(x=>x.pending).length+' · 共 '+items.length+' 条</small></div>'+
   '<div class="dashboard-list-body request-feed" role="region" aria-label="我的申请">'+(items.map((it,i)=>
    '<button class="dashboard-row" data-my-request="'+i+'" '+(it.id?'id="permission-request-'+it.id+'"':'')+'><span class="dashboard-row-main"><strong>'+escapeHtml(it.type)+(it.id?' · #'+it.id:'')+'</strong><small>'+escapeHtml(it.title)+'</small></span>'+
    '<span class="dashboard-row-end">'+chip(escapeHtml(it.status),it.pending?'warn':it.status==='已撤回'?'withdrawn':['已拒绝','已驳回'].includes(it.status)?'bad':['已批准','已生效'].includes(it.status)?'good':'')+
    '<small>'+(it.at?timelineTimeFormat.format(it.at):'')+'</small></span><span class="access-chevron">›</span></button>').join('')||'<p class="muted">暂无申请记录</p>')+'</div></section>';
 }
 function viewApplication(it){
  if(!it)return;
  const {r,x,b,idx,pending}=it,esc=escapeHtml;
  const rows=[['状态',statusText(it.status)],['提交时间',it.at?timelineTimeFormat.format(it.at):'—']];
  const add=(label,value)=>{if(value)rows.push([label,esc(value)])};
  let more='';
  if(r){
   add('申请单号','#'+r.id);add('申请对象',r.project||r.ramName||r.masked||r.name||r.account);
   if(r.family==='removeIdentity'){
    add('所属 RAM',r.name);add('删除范围',r.console?'整个 RAM 及全部关联 AK':r.masked);
   }
   add('申请内容',r.resourceGroup?r.reason:r.content||r.reason||r.purpose);
   if(r.resourceGroup){
    add('申请操作',groupActions(values(r.requestedDocument.Statement[0]?.Action)));
    if(r.approvedDocument)add('批准操作',groupActions(r.permissions));
   }
   if(r.tags)add('申请标签',r.tags.join('、'));
   if(r.ids)add('涉及账号',memberText(r.ids));
   if(r.owners)add('项目负责人',memberText(r.owners));
   add('审批人',r.by);add('意见',r.note);add('处理时间',r.withdrawnAt||r.at||r.updated);
   add('申请策略',(r.requestedPolicies||r.requested||[]).join('、'));
   add('申请移除',r.requestedRemove?.join('、'));
   add('批准移除',r.remove?.join('、'));
   more=permissionHistory(r)+policySummary(r.requestedDocument||r.policy||r.rules,'申请原文')+policySummary(r.approvedDocument,'批准策略');
  }else{
   add('所属订单',b.name);add('交付',b.title);add('批次',b.batch);
   if(x){add('延期时长',x.hours+' 小时');add('申请理由',x.reason);add('意见',x.decisionNote)}
   more='<button type="button" class="secondary" data-open-project="'+idx+'">查看交付</button>';
  }
  openDialog(esc(it.type),'<div class="group-overview">'+facts(rows)+more+
   (pending?'<form class="rule" data-withdraw><p class="form-result"></p><button class="secondary oss-reject">撤回申请</button></form>':'')+'</div>',{wide:true});
  const f=dialog.querySelector('[data-withdraw]');
  if(f)f.onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   if(!confirm('确认撤回这笔申请？撤回后将保留记录，如需继续须重新申请。'))return;
   if(r)return send('withdraw',{id:r.id,family:r.family},f);
   state.project=idx;
   return flow(x?'ak-extension-withdraw':'withdraw-application',{reason:'申请人主动撤回'},f);
  };
 }
 app.addEventListener('click',e=>{
  const b=e.target.closest('[data-my-request]');
  if(b)viewApplication(applications()[Number(b.dataset.myRequest)]);
 });
 dialog.addEventListener('click',e=>{
  if(!e.target.closest('[data-withdraw-extension]'))return;
  viewApplication(applications().find(it=>it.x&&it.idx===state.project&&it.pending));
 });
 const auditLabels={registered:'已登记',normal:'正常',cloud:'云端授权',binding:'绑定一致',extra:'额外授权',unknown:'未核实',missing:'授权异常 · 云端缺失',changed:'授权异常 · 正文不同'};
 const auditMark=code=>{
  const status=Object.hasOwn(auditLabels,code)?code:'unknown';
  return '<span class="audit-tone '+status+'">'+auditLabels[status]+'</span>';
 };
 // Selection history guides display only. The cloud document remains authoritative.
 function policyBase(key){
  return /^(Custom\/safe-lab-(?:json|p|ak-p)-\d+)(?:-\d+)?$/.exec(key)?.[1]||key;
 }
 function policyParts(policies,base){
  return policies.filter(p=>!p.resourceGroup&&policyBase(p.key)===base)
   .sort((a,b)=>a.key.localeCompare(b.key,'en',{numeric:true}));
 }
 function policyRecord(key){
  const base=policyBase(key),id=base.match(/^Custom\/safe-lab-json-(\d+)$/)?.[1];
  return id?[...personalChanges,...state.grants,...state.programKeys].find(x=>String(x.id)===id):
   [...state.sharedAk,...ossRequests].find(x=>x.cloudPolicy&&'Custom/'+x.cloudPolicy===base);
 }
 function policyHints(key){
  const r=policyRecord(key);
  return [r?.policies,r?.review?.policies,r?.requestedPolicies,r?.requested,r?.before].filter(Array.isArray).flat();
 }
 async function prepareAuditCards(sources,company=false){
  const policies=sources.flatMap(s=>s.policies).filter(p=>p.document);
  if(!policies.length)return;
  if(company){
   for(const p of policies){
    const rows=values(p.document.Statement);
    p.cards=p.key.startsWith('System/')?[{k:p.key.slice(7),rows}]:permissionGroups(rows);
   }
   return;
  }
  const keys=new Set(policies.flatMap(p=>p.key.startsWith('System/')?[]:policyHints(p.key)));
  const catalog=await api('/api/ram/policies').catch(()=>null);
  const names=new Map((catalog?.catalog||[]).map(p=>[p.key,p.description]));
  const library=await systemLibrary(catalog?.catalog||[]);
  const patterns=new Map(library.byName);
  await Promise.all([...keys].filter(k=>!patterns.has(k)&&!k.startsWith('Custom/')&&(!catalog||names.has(k))).map(async k=>{
   try{
    const doc=await api('/api/ram/policy-document?key='+encodeURIComponent(k));
    if(doc.Version==='1'&&Array.isArray(doc.Statement)&&doc.Statement.length)patterns.set(k,doc.Statement);
   }catch{/* Leave unmatched statements visible without asserting a preset name. */}
  }));
  for(const p of policies){
   const rows=values(p.document.Statement);
   const templates=[...new Set(policyHints(p.key))].filter(k=>patterns.has(k)).map(k=>[k,patterns.get(k)]);
   p.cards=p.key.startsWith('System/')&&rows.length?[{k:p.key.slice(7),rows}]:permissionGroups(rows,templates,library);
   const record=p.status==='normal'&&!p.resourceGroup?policyRecord(p.key):null;
   const purposes=new Map();
   record?.approvedDocument?.Statement?.forEach((row,i)=>{
    if(record.approvedNotes?.[i])purposes.set(statementKey(row),record.approvedNotes[i]);
   });
   for(const card of p.cards){
    card.description=names.get(card.k);
    card.purpose=[...new Set(card.rows.map(row=>purposes.get(statementKey(row))))].filter(Boolean).join(' / ')||record?.purpose;
   }
   p.incomplete=!catalog||library.incomplete;
  }
 }
 function auditTiles(p,origin=""){
  const esc=escapeHtml,status=p.detaching?'待移除':auditMark(p.status);
  if(!p.cards?.length){
   const note=p.status==='missing'?'仅平台有记录，未从此来源获得权限':!p.document?'正文未核实，不能判断具体授权':values(p.document.Statement).length?'查看策略规则':'空策略';
   return '<article class="grant-tile policy-tile '+p.status+'" data-key="'+esc(p.key)+'"><div class="between"><small>'+status+'</small></div>'+
    '<button type="button" class="tile-open" data-rule-view><strong>'+esc(p.key)+'</strong><small>'+note+'</small></button>'+
    sheet(p.key,'<p>'+esc(origin)+'</p><p>'+note+'</p>'+ruleBreakdown(values(p.document?.Statement)),'rule-sheet')+'</article>';
  }
  return p.cards.map(c=>policyTile({...c,resourceGroup:p.resourceGroup},{key:p.key,description:c.description,status,tone:p.detaching?'removed':p.status,source:[origin,p.key,p.version].filter(Boolean).join(' / '),showJson:false})).join('');
 }
 function auditDifference(p){
  if(!['changed','missing','extra'].includes(p.status))return '';
  const rules=doc=>values(doc.Statement).length?ruleBreakdown(values(doc.Statement)):'<p>无规则</p>';
  return '<details class="audit-diff"><summary>查看差异 · '+escapeHtml(p.key)+'</summary>'+
   (p.registeredDocument?'<strong>平台登记</strong>'+rules(p.registeredDocument):'<strong>平台批准</strong>'+(p.approved?rules(p.approved):p.status==='extra'?'<p>无此授权</p>':'<p>仅记录策略绑定</p>'))+
   '<strong>阿里云实际</strong>'+(p.document?rules(p.document):p.status==='missing'?'<p>无此授权</p>':'<p>正文未核实</p>')+'</details>';
 }
 const orderedPolicies=s=>[...s.policies].sort((a,b)=>a.key.localeCompare(b.key,'en',{numeric:true}));
 function auditCards(sources){
  const tiles=sources.flatMap(s=>orderedPolicies(s).map(p=>auditTiles(p,s.group?'继承自 '+(s.label||s.group):'直接授权'))).join('');
  return tiles?'<div class="grant-grid">'+tiles+'</div>':'';
 }
 function auditPolicies({sources,warnings=[]},groupOnly=false){
  const esc=escapeHtml;
  return [false,true].map(group=>{
   const scope=sources.filter(s=>(groupOnly||!!s.group)===group);
   if(!scope.some(s=>s.policies.length||s.complete===false||s.membership&&s.membership!=='normal'))return '';
   const doc={Version:'1',Statement:[]},title=group?'组授权':'直接授权';
   let partial=group&&warnings.some(w=>w.includes('所属用户组未完整读取'));
   const origins=scope.map(s=>{
    const absent=['missing','unknown'].includes(s.membership);
    if(absent||s.complete===false)partial=true;
    const label=group?[...new Set([s.label,s.group].filter(Boolean))].join(' · '):'';
    const heading=(label?'<strong>'+esc(label)+'</strong>':'')+
     (s.membership&&s.membership!=='normal'?auditMark(s.membership):'');
    const names=orderedPolicies(s).map(p=>{
     const rows=p.document?.Statement;
     // Resource-group bindings restrict scope outside the policy document.
     const include=!absent&&!p.resourceGroup&&p.status!=='missing'&&p.document?.Version==='1'&&Array.isArray(rows)&&rows.length;
     if(include)doc.Statement.push(...rows);
     else partial=true;
     const note=p.resourceGroup?'仅限资源组 '+p.resourceGroup+'，未合并':!include?'未合并':p.status==='binding'?'按策略名核对':'';
     return '<div><small>'+esc([p.key,p.version,note].filter(Boolean).join(' '))+'</small></div>'+auditDifference(p);
    }).join('');
    return heading+names;
   }).join('');
   const count=doc.Statement.length;
   return '<section class="combined-policy" data-policy-scope="'+(group?'group':'direct')+'">'+
    '<div class="audit-title"><strong>'+title+' · '+count+' 条规则</strong>'+
    (count&&!partial?'<button type="button" class="secondary" aria-label="复制'+title+' JSON" data-copy-policy>复制合并 JSON</button>':'')+'</div>'+
    (partial?'<p class="warning">授权未完整合并，请核对下方来源。</p>':'')+
    (count?policySummary(doc,'查看'+(partial?'已核实的':'')+title+' JSON'):'')+origins+'</section>';
  }).join('');
 }
 document.addEventListener('click',async event=>{
  const button=event.target.closest('[data-copy-policy],[data-copy-json]');
  if(!button)return;
  const merged=button.closest('.combined-policy');
  const node=button.hasAttribute('data-copy-policy')?merged.querySelector(':scope > details pre'):
   button.closest('.policy-json')?.querySelector('[data-document]')||button.previousElementSibling;
  const content=node.value??node.jsonSource??node.textContent;
  try{JSON.parse(content)}catch{return notify('请先检查 JSON 格式','bad')}
  try{
   await navigator.clipboard.writeText(content);
   notify('已复制 JSON');
  }catch{
   if(!node.isConnected)return;
   if(node.tagName==='PRE'&&!node.jsonSource){
    for(let parent=node.parentElement;parent;parent=parent.parentElement)if(parent.matches('details'))parent.open=true;
    const range=document.createRange();
    range.selectNodeContents(node);
    const selection=window.getSelection();
    selection.removeAllRanges();selection.addRange(range);
    node.scrollIntoView({block:'nearest'});
    return notify('浏览器未允许复制，请手动复制已选中的 JSON','bad');
   }
   const manual=document.createElement('textarea');
   manual.value=content;manual.readOnly=true;
   manual.setAttribute('aria-label','请手动复制 JSON');
   button.after(manual);manual.select();
   manual.onblur=()=>manual.remove();
   notify('浏览器未允许复制，请手动复制已选中的 JSON','bad');
  }
 });
 function limitCards(grid){
  const items=grid.querySelectorAll(':scope > .grant-tile,:scope > .account-tile');
  let more=grid.querySelector(':scope > [data-expand-cards]');
  const expanded=grid.classList.contains('expanded');
  items.forEach((card,i)=>card.hidden=!expanded&&i>=4);
  if(items.length<=4){more?.remove();return}
  if(!more){
   more=document.createElement('button');
   more.type='button';more.className='rights-link';more.dataset.expandCards='';
   more.onclick=()=>{grid.classList.toggle('expanded');limitCards(grid)};
   grid.append(more);
  }
  more.textContent=expanded?'收起':'展开全部（'+items.length+'）';
  more.setAttribute('aria-expanded',String(expanded));
 }
 // New dialogs, reconciliation results and editor redraws all replace their content.
 new MutationObserver(records=>{
  const grids=new Set();
  for(const record of records){
   if(record.target.matches('.grant-grid'))grids.add(record.target);
   for(const node of record.addedNodes){
    if(node.nodeType!==1)continue;
    if(node.matches('.grant-grid'))grids.add(node);
    node.querySelectorAll('.grant-grid').forEach(g=>grids.add(g));
    const blocks=node.matches('pre')?[node]:node.querySelectorAll('pre');
    for(const pre of blocks){
     if(!pre.isConnected||!pre.matches('.access-json,[data-policy-diff] pre,pre[aria-label="授权 JSON"]')||pre.closest('.policy-json,.combined-policy')||pre.nextElementSibling?.hasAttribute('data-copy-json'))continue;
     pre.insertAdjacentHTML('afterend','<button type="button" class="secondary" data-copy-json>复制 JSON</button>');
    }
   }
  }
  for(const grid of grids)if(grid.querySelector('.policy-tile,.account-tile,.grant-tile[data-key]'))limitCards(grid);
 }).observe(document.body,{subtree:true,childList:true});
 function registerButton(container,registration,refresh){
  if(state.role!=='cto'||!registration)return;
  const button=document.createElement('button');
  button.type='button';button.className='secondary';button.dataset.registerGrants='';
  button.textContent='同步到平台';
  button.onclick=()=>registerDialog(registration,refresh);
  container.append(button);
 }
 function registerDialog(registration,refresh){
   const {account,scope,stamp,name,sources}=registration,esc=escapeHtml;
   const rows=Object.entries(sources).map(([id,s])=>{
    const label=scope==='resource'?'资源组 '+s.label:id==='direct'?'直接授权':'用户组 '+s.label;
    const policies=Object.entries(s.policies).map(([key,p])=>
     '<details><summary>'+esc(key)+' · '+esc(p.version)+'</summary><pre class="access-json">'+
      esc(JSON.stringify(p.document,null,2))+'</pre><button class="secondary" data-copy-json type="button">复制 JSON</button></details>').join('');
    return '<section><strong>'+esc(label)+'</strong>'+(s.member?'<p>登记该账号已加入此组的关系</p>':'')+policies+'</section>';
   }).join('');
   openDialog('同步到平台','<form class="rule" id="register-grants"><h3>'+esc(name)+'</h3>'+
    '<p class="muted">仅登记授权来源和策略。云端不变，个人直授仍会告警。</p>'+
    rows+roleProof()+'<p role="alert" class="form-result"></p>'+
    accessActions('<button class="primary" type="submit">确认同步</button>')+'</form>');
   const form=dialog.querySelector('#register-grants');
   form.afterCreate=refresh;
   form.onsubmit=e=>{
    e.preventDefault();e.stopPropagation();
    send('registerGrants',{account,scope,stamp},form);
   };
 }
 function renderAudit(box,data,groupOnly){
  const sources=data.sources;
  // Only match the edited source. A personal grant can have the same name as a group grant.
  const source=sources.find(s=>!!s.group===groupOnly);
  box.bindGroup?.(source?.policies||[]);
  const bound=source?.policies.filter(p=>box.keys?.has(p.key))||[];
  box.bindings=new Map(bound.map(p=>[p.key,p]));
  box.updateCards?.();
  const status=sources.flatMap(s=>[s.membership,...s.policies.map(p=>p.status)]);
  const count=status.filter(t=>['extra','changed','missing'].includes(t)).length;
  const partial=data.warnings.length||status.includes('unknown')||bound.length<(box.keys?.size||0);
  const issues=accountIssues(data),flagged=issues.length>0;
  const summary=flagged?'发现账号异常':count?'发现授权差异':partial?'核对未完成':data.external?'已读取云端权限':'已核对 · 无差异';
  const rest=sources.map(s=>({...s,policies:s.policies.filter(p=>!bound.includes(p))}));
  const displayed=rest.filter(s=>s.policies.length||s.membership!=='normal');
  box.innerHTML=(data.permissionDescription?'<div class="permission-brief"><strong>权限描述</strong><p>'+escapeHtml(data.permissionDescription)+'</p></div>':'')+'<div class="audit-head"><div><strong class="audit-tone '+(count||flagged?'changed':partial?'unknown':'normal')+'">'+summary+'</strong>'+
   '<br><small>'+(groupOnly||data.linkedGroup?'RAM 用户组策略':'RAM 直接授权与用户组')+' · '+escapeHtml(data.at)+'（北京时间）</small></div><button type="button" data-recheck class="secondary">重新核对</button></div>'+
   (sources.some(s=>s.policies.some(p=>p.incomplete))?'<p class="muted">系统策略库尚未完整加载，名称识别可能不完整。对账仍依据原始策略。</p>':'')+
   issues.map(w=>'<p class="decision-rejected-text">'+escapeHtml(w)+'</p>').join('')+
   (!data.linkedGroup&&!groupOnly?sources.filter(s=>s.group&&['normal','registered'].includes(s.membership)&&s.policies.some(p=>p.document)).map(s=>
    '<p class="muted">继承自 '+escapeHtml(s.label||s.group)+(s.label&&s.label!==s.group?'（'+escapeHtml(s.group)+'）':'')+'</p>').join(''):'')+
   data.warnings.map(w=>'<p class="audit-tone unknown">'+escapeHtml(w)+'</p>').join('')+
   (auditCards(displayed)||(box.keys?'':'<p class="muted">'+(partial?'授权未完全核实':'暂无授权策略')+'</p>'))+
   auditPolicies(data,groupOnly||data.linkedGroup);
  const head=box.querySelector('.audit-head');
  registerButton(head,data.registration,()=>box.querySelector('[data-recheck]')?.click());
  if(state.role==='cto'&&box.dataset.subject&&!data.external&&!box.keys){
   const rg=document.createElement('button');
   rg.type='button';rg.className='secondary';rg.dataset.inspectResources='';rg.textContent='核对资源组';
   rg.onclick=()=>resourceGroups(box.dataset.subject);
   head.append(rg);
  }
 }
 async function auditPanel(box,account){
  const finish=loadingPolicies();
  box.dataset.subject=account;
  box.classList.add('ram-audit');
  box.innerHTML='<p role="status">正在核对阿里云授权和平台记录…</p>';
  box.bindings=null;
  box.redraw=null;
  box.updateCards?.();
  try{
   const data=await api('/api/ram/reconciliation?account='+encodeURIComponent(account));
   if(data.unconfigured){box.textContent='平台尚未配置此共享权限。';return}
   const groupOnly=/^(group|sharedAk)-/.test(account);
   await prepareAuditCards(groupOnly?data.sources.map(s=>({policies:s.policies.filter(p=>p.status==='extra'||p.status==='registered')})):data.sources);
   box.redraw=()=>{
    renderAudit(box,data,groupOnly);
    box.querySelector('[data-recheck]').onclick=()=>auditPanel(box,account);
   };
   box.redraw();
  }catch(error){
   box.innerHTML='<p class="audit-tone unknown">未核实 · '+escapeHtml(error.message)+'</p><button type="button" data-recheck class="secondary">重新核对</button>';
   box.querySelector('[data-recheck]').onclick=()=>auditPanel(box,account);
  }finally{finish();box.refreshDiff?.()}
 }
 function keyTime(iso){
  const at=Date.parse(iso);
  return Number.isFinite(at)?timelineTimeFormat.format(at):'未核实';
 }
 function loginActivity(anchor,target){
  const box=document.createElement('section');
  box.className='row';box.dataset.loginActivity='';
  anchor.before(box);
  activity(box,target,true);
 }
 async function activity(box,target,login=false){
  const query=op=>postLive('/api/ram/key-card',{...target,op},AbortSignal.timeout(55000));
  const label=login?'最后密码登录':'最后使用时间';
  box.innerHTML='<div role="status">正在查询'+label+'…</div><details data-ip-history><summary>来源 IP 列表</summary><div role="status"></div></details>';
  const header=box.firstElementChild,details=box.lastElementChild,list=details.lastElementChild;
  const retry=(area,fn,text)=>{
   const button=document.createElement('button');
   button.type='button';button.className='secondary';button.textContent=text;button.onclick=fn;
   area.append(button);
  };
  const summary=query(login?'login':'usage');
  let loaded=false;
  const load=async()=>{
   if(loaded||!details.open)return;
   loaded=true;
   list.textContent='正在核对操作审计…';
   try{
    const [data,latest]=await Promise.all([query(login?'loginIps':'ips'),summary.catch(()=>null)]);
    const rows=new Map(data.ips.map(x=>[x.ip,x.at]));
    const at=latest?.ipAt||latest?.lastUsedAt;
    if(latest?.ip&&Date.parse(at)>=Date.parse(data.start)&&Date.parse(at)>Date.parse(rows.get(latest.ip)||'1970-01-01'))
     rows.set(latest.ip,at);
    const ordered=[...rows].sort((a,b)=>Date.parse(b[1])-Date.parse(a[1]));
    list.innerHTML='<small>近 '+Number(data.days)+' 天 · 每个 IP 最近一次'+(login?'登录':'使用')+'（北京时间）</small>'+
     (ordered.length?facts(ordered.map(([ip,time])=>[escapeHtml(ip),keyTime(time)])):'<p>未查到可核实的来源 IP。</p>')+
     (data.partial?'<small>仅显示已查到的部分记录。</small>':'');
   }catch(e){
    const latest=await summary.catch(()=>null);
    list.textContent=e.status===503?e.message:'未能查询 IP 列表，请刷新账号后重试。';
    if(latest?.ip&&e.status===503)
     list.insertAdjacentHTML('afterbegin',facts([['最近核实的 IP',escapeHtml(latest.ip)],['记录时间（北京时间）',keyTime(latest.ipAt||latest.lastUsedAt)]]));
    retry(list,()=>{loaded=false;load()},'重新查询 IP');
   }
  };
  details.ontoggle=load;
  try{
   const latest=await summary;
   const date=login?latest.lastLoginAt:latest.lastUsedAt;
   header.innerHTML='<div class="activity-time"><strong>'+label+' <small>北京时间</small></strong>'+
    (date?'<time>'+keyTime(date)+'</time>':latest.notice?'':'暂无记录')+'</div>'+
    (latest.notice?'<p class="muted">'+escapeHtml(latest.notice)+'</p>':'');
   if(date&&!latest.retry)return;
  }catch(e){
   if(e.status===403){box.remove();return}
   header.textContent=e.name==='TimeoutError'?'查询超时。':e.status===503?e.message:'未能核实'+label+'，请刷新后重试。';
  }
  retry(header,()=>activity(box,target,login),login?'重新查询登录记录':'重新查询使用记录');
 }
 function keyCard(anchor,name,target){
  const card=document.createElement('section');
  card.className='row';card.dataset.keyCard='';
  card.tabIndex=-1;
  card.setAttribute('aria-label','AK 管理与使用记录');
  anchor.before(card);
  if(!target.masked||!target.ref||(target.kind==='bound'&&(!target.revision||target.created==null))){
   card.textContent='无法核对具体 AK，请重新核对账号。';
   return;
  }
  const path='/api/ram/key-card';
  const states={available:'未授权',granted:'已授权',revoked:'已撤回',unavailable:'不可用'};
  const titles={grant:'授权 CTO 下载',revoke:'撤回 CTO 授权',download:'验密下载'};
  const esc=escapeHtml;
  async function refresh(){
   if(card.contains(document.activeElement))card.focus({preventScroll:true});
   card.innerHTML='<div data-key-status role="status">正在核对 CTO 下载授权…</div><div data-key-usage role="status" hidden></div>';
   const status=card.querySelector('[data-key-status]'),records=card.querySelector('[data-key-usage]');
   try{
    const info=await postLive(path,{...target,op:'status'},AbortSignal.timeout(20000));
    if(!Object.hasOwn(states,info.state)||!Number.isSafeInteger(info.seq)||!info.stamp)throw Error();
    const controls=[];
    if(info.canGrant)controls.push('grant');
    if(info.canRevoke)controls.push('revoke');
    if(info.canDownload&&state.role==='cto'&&info.state==='granted')controls.push('download');
    status.innerHTML='<div class="between"><strong>CTO 下载授权</strong>'+chip(states[info.state],info.state==='granted'?'good':'')+'</div>'+
     (info.reason?'<p class="muted">'+esc(info.reason)+'</p>':'')+
     '<div class="oss-buttons">'+controls.map(op=>'<button type="button" class="secondary" data-key-op="'+op+'">'+titles[op]+'</button>').join('')+
     '<button type="button" class="secondary" data-key-refresh>刷新状态</button>'+
     (info.canRotate&&state.role==='cto'?'<button type="button" class="secondary decision-rejected-text" data-rotate-ak>重签 AK</button>':'')+'</div>';
    const rotate=status.querySelector('[data-rotate-ak]');
    if(rotate)rotate.onclick=()=>{
     openDialog('重签 AK','<form class="rule" data-rotate-proof>'+facts([['RAM 登录名',esc(name)],['当前 AK',esc(target.masked)]])+
      '<p class="warning">旧 AK 将立即停用，正在使用它的程序会中断。同一 RAM 下会签发新 AK，权限和到期时间保持不变。</p>'+
      '<p>平台只保留新钥卡片，云端保留已停用的旧钥。旧钥的 CTO 下载授权失效。</p>'+
      roleProof()+'<p class="form-result" role="alert"></p>'+accessActions('<button class="primary">确认停用旧钥并重签</button>')+'</form>');
     const f=dialog.querySelector('[data-rotate-proof]');
     f.onsubmit=e=>{
      e.preventDefault();e.stopPropagation();
      send('rotateAk',{...target,seq:info.seq,stamp:info.stamp},f);
     };
    };
    status.querySelector('[data-key-refresh]').onclick=refresh;
    status.querySelectorAll('[data-key-op]').forEach(b=>b.onclick=()=>confirmKey(b.dataset.keyOp,info));
    if(info.canUsage){records.hidden=false;activity(records,target)}
   }catch{
    status.innerHTML='<p>CTO 下载授权未核实。</p><button type="button" class="secondary">重新核对授权</button>';
    status.querySelector('button').onclick=refresh;
   }
  }
  function confirmKey(op,{seq,stamp}){
   const help={grant:'仅授权 CTO 下载这把 AK，直到撤回、换钥或归属变化。每次下载都须复验工作台密码。',
    revoke:'撤回后，CTO 无法再通过此授权下载这把 AK。已下载的文件无法收回。',
    download:'每次下载都须复验工作台密码。JSON 文件未加密，请妥善保管。'};
   const rows=[['RAM 登录名',esc(name||'未核实')],['AK',esc(target.masked)]];
   if(target.created)rows.push(['创建时间（北京时间）',keyTime(target.created)]);
   openDialog(titles[op],'<form class="rule" data-key-proof>'+facts(rows)+'<p>'+help[op]+'</p>'+roleProof()+
    '<p class="form-result" role="alert"></p>'+accessActions('<button type="submit" class="primary">'+titles[op]+'</button>')+'</form>');
   const form=dialog.querySelector('[data-key-proof]');
   form.onsubmit=async e=>{
    e.preventDefault();e.stopPropagation();
    const submit=form.querySelector('.primary');
    if(submit.disabled)return;
    submit.disabled=true;
    const field=form.querySelector('[data-proof]'),proof=field.value;
    field.value='';field.disabled=true;
    card.querySelectorAll('button').forEach(b=>b.disabled=true);
    try{
     const result=await postLive(path,{...target,op,seq,stamp,proof});
     if(!form.isConnected)return;
     if(op==='download')downloadCredentials('ak',{AccessKeyId:result.id,AccessKeySecret:result.secret});
     else notify(op==='grant'?'已授权 CTO 下载这把 AK':'已撤回 CTO 下载授权','good');
     returnDialog();
    }catch(error){
     const reason=error instanceof SyntaxError?'响应不完整，操作结果未核实。':error.message;
     form.querySelector('.form-result').textContent=reason+' 请返回核对最新状态。';
    }finally{refresh()}
   };
  }
  refresh();
 }
 function keyDetails(box,account,key){
  if(!key)loginActivity(box,{kind:'console',ref:account.id});
  else if(key.console&&!key.targetKey&&key.keyState==='Active')loginActivity(box,{kind:'program',ref:String(key.id)});
  if(key&&!key.console&&!key.targetKey&&['Active','Inactive'].includes(key.keyState)){
   keyCard(box,key.name,{kind:'program',ref:String(key.id),masked:key.masked});
  }
  return auditPanel(box,key?'program-'+key.id:account.id);
 }
 function addAudit(anchor,id){
  const panel=document.createElement('section');
  anchor.after(panel);
  auditPanel(panel,id);
  return panel;
 }
 const keyStatus=k=>k.keyState==='Active'&&k.until&&k.until<=serverNow()?'已到期':({Active:'使用中',Inactive:'已停用',Deleted:'已删除'})[k.keyState]||k.status;
 function personalKeys(actor=state.role==='cto'?state.teamDirectory.find(m=>m.id===teamIds[audience()])?.login:identity){
  return state.programKeys.filter(k=>!k.root&&!k.targetKey&&['Active','Inactive'].includes(k.keyState)&&k.applicant===actor);
 }
 function personalKeyCards(){
  return personalKeys().map(k=>{
   const attr='data-personal-key="'+k.id+'"';
   const edit=state.role==='cto'&&keyStatus(k)==='使用中';
   return rightsCard(k.console?'RAM':'AK',k.console?'blue':k.keyState==='Active'?'green':'orange',k.console?'个人 RAM':'个人 AK',(k.masked||'#'+k.id)+' · '+keyStatus(k),attr,edit?'data-key-change="'+k.id+'"':attr,edit?'编辑权限':'查看详情','',k.permissionDescription);
  });
 }
 app.addEventListener('click',e=>{
  if(e.target.closest('[data-reset-member]'))return resetMemberPassword();
  if(e.target.closest('[data-direct-grant]'))return directGrant();
  const b=e.target.closest('[data-personal-key],[data-key-change]');
  if(!b)return;
  const key=personalKeys().find(k=>k.id===Number(b.dataset.personalKey||b.dataset.keyChange));
  if(!key)return;
  if(b.dataset.keyChange)return programForm([],null,key);
  personalKeyDetail(key);
 });
 function personalKeyDetail(key){
  const changes=state.programKeys.filter(r=>r.targetKey===key.id);
  openDialog((key.console?'个人 RAM · ':'个人 AK · ')+escapeHtml(key.masked||'#'+key.id),
   '<div class="group-overview" data-key-detail></div>',{wide:true});
  const detail=dialog.querySelector('[data-key-detail]');
  const scope=document.createElement('section');
  detail.append(scope,keyPanel([key],{readOnly:true}));
  keyDetails(scope,null,key);
  if(changes.length){
   const history=document.createElement('details');
   history.innerHTML='<summary>权限变更记录（'+changes.length+'）</summary>';
   history.open=changes.some(r=>r.status==='待审批');
   history.append(keyPanel(changes));
   detail.append(history);
  }
 }
 app.addEventListener('click',e=>{
  const b=e.target.closest('[data-program-review]');
  if(!b||state.role!=='cto')return;
  const k=state.programKeys.find(x=>x.id===Number(b.dataset.programReview));
  if(!k)return;
  openDialog(escapeHtml(permissionItem(k,'program').type)+' · #'+k.id,'<div data-program-detail></div>',{wide:true});
  const detail=dialog.querySelector('[data-program-detail]');
  detail.append(keyPanel([k],{review:true}));
  if(k.status==='待审批'&&k.requestedDocument){
   const prior=k.targetKey?state.programKeys.find(x=>x.id===k.previousGrant)?.approvedDocument:{Version:'1',Statement:[]};
   if(!prior)return;
   const diff=document.createElement('section');
   diff.dataset.policyDiff='';
   policyDiff(diff,prior,k.requestedDocument);
   if(diff.childElementCount)detail.querySelector('details pre').replaceWith(diff);
  }
 });
 function keyPanel(items,{group,consoleMode=false,readOnly=false,review=false}={}){
  const cto=state.role==='cto',panel=document.createElement('section');
  panel.className='section-space';
  const login=id=>state.teamDirectory.find(m=>m.id===id)?.login;
  const roster=group&&{leaders:owners(group).map(login),participants:group.ids.map(login)};
  panel.innerHTML=items.map(k=>{
     const btn=(op,title)=>'<button class="secondary" data-program="'+op+'" data-id="'+k.id+'">'+title+'</button>';
     const status=keyStatus(k);
     const scope=group&&status==='使用中'&&!k.targetKey?'<p>允许下载　'+viewerSummary(roster,k.viewers)+'</p>':'';
     const controls=status==='已到期'&&!cto?'请在交付中申请延期':readOnly?(!cto&&k.keyState==='Active'?btn('show','验密下载'):''):cto?(k.status==='待审批'?btn('approve','批准并下发')+btn('reject','驳回'):k.console?'':k.keyState==='Active'?btn('disable','停用密钥'):k.keyState==='Inactive'?btn('delete','删除密钥'):''):k.keyState==='Active'?btn('show','验密下载')+(k.root?btn('change',k.console?'账号权限变更':'AK 权限变更'):''):'';
     const edit=cto&&k.keyState==='Active'&&!k.targetKey?btn('change','编辑权限'):'';
     const info=programSummary(k,!review&&!!(k.keyState||k.targetKey))+
      '<small>'+escapeHtml([nameOf(k.applicant),k.created,k.by||k.status,k.note].filter(Boolean).join('　'))+'</small>';
     return '<article class="row">'+(k.keyState&&!k.targetKey?identitySummary(k,k.root?(k.console?'项目专用 RAM 账号':'项目专用 AK'):k.console?'个人 RAM':'个人 AK'):'<div class="between"><strong>'+escapeHtml(k.targetKey?'权限变更 #'+k.id:k.project||(k.console?'个人 RAM':'个人 AK'))+'</strong>'+chip(escapeHtml(status),status==='使用中'?'good':'')+'</div>')+
      '<p>'+escapeHtml(k.purpose||'')+'</p>'+scope+
      (k.keyState?'<details><summary>申请与授权记录</summary>'+info+'</details>':info)+
      '<div class="oss-buttons">'+edit+(scope&&isOwner(group)?btn('visibility','设置可见成员'):'')+controls+(k.keyState&&!k.targetKey&&!k.batch&&!k.sharedDelivery?removeIdentityButton('program',k.id,k.name):'')+'</div></article>';
    }).join('');
  panel.onclick=e=>{
   const b=e.target.closest('[data-program]');if(!b)return;
   const operation=b.dataset.program,id=Number(b.dataset.id);
   if(operation==='record')return viewApplication({...permissionItem(items.find(k=>k.id===id),'program'),pending:false});
   if(operation==='visibility'){
    const key=items.find(k=>k.id===id);
    openDialog('设置可见成员','<form class="rule"><strong>'+escapeHtml(key.project+' · '+key.masked)+'</strong>'+
     viewerPicker(roster,key.viewers,consoleMode?'项目账号':'项目 AK')+
     '<small>仅影响今后的下载，已下载的密码或密钥仍可使用。</small>'+roleProof()+
     '<p class="form-result" role="status"></p>'+accessActions('<button class="primary">保存可见范围</button>')+'</form>');
    const form=dialog.querySelector('form');
    form.onsubmit=e=>{
     e.preventDefault();e.stopPropagation();
     const viewers=readViewers(form);
     if(viewers)send('program',{operation,id,viewers,approve:false},form);
    };
    return;
   }
   if(operation==='change'){
    const pending=state.programKeys.find(k=>k.targetKey===id&&k.status==='待审批');
    if(pending)return openDialog('AK 权限变更','<p>申请 #'+pending.id+' 正在等待 CTO 审批。</p>'+programSummary(pending));
    return programForm([],null,state.programKeys.find(k=>k.id===id));
   }
   if(operation==='approve'&&state.programKeys.find(k=>k.id===id)?.root)return programForm([],state.programKeys.find(k=>k.id===id));
   let fields=operation==='reject'?'<label>说明<textarea required maxlength="400" name="reason"></textarea></label>':'';
   if(operation==='approve')fields+=items.find(k=>k.id===id)?.console?'<p>个人 RAM · 仅控制台登录，首次登录须绑定 MFA。</p>':'<p>个人 AK · 仅程序访问，不开放控制台。业务权限由所属组提供。</p>';
   fields+='<label>工作台登录密码<input data-proof type="password" autocomplete="current-password" required></label>';
   openDialog(b.textContent,'<form class="rule" id="program-form">'+(operation==='show'?'<p>下载的 JSON 文件未加密，请妥善保管。</p>':'')+fields+'<p role="status" class="form-result"></p>'+accessActions('<button class="primary">'+escapeHtml(b.textContent)+'</button>')+'</form>');
   const f=document.getElementById('program-form');
   f.onsubmit=async ev=>{
    ev.preventDefault();ev.stopPropagation();
    const fd=new FormData(f);
    if(operation!=='show')return send('program',{operation,id,root:Number(fd.get('root')),policies:fd.getAll('policy'),reason:fd.get('reason'),approve:operation!=='reject'},f);
    const field=f.querySelector('[data-proof]'),proof=field.value;field.value='';
    const submit=f.querySelector('.primary');
    if(submit.disabled)return;
    submit.disabled=true;
    try{
     const r=await postLive('/api/program/reveal',{account:String(id),proof});
     if(!f.isConnected)return;
     if(items.find(k=>k.id===id)?.console)downloadCredentials('ram',{login:r.id,password:r.secret});
     else downloadCredentials('ak',{AccessKeyId:r.id,AccessKeySecret:r.secret});
     returnDialog();
    }catch(err){f.querySelector('.form-result').textContent=err.message}
    finally{submit.disabled=false}
   };
  };
  return panel;
 }
 function postLive(path,data,signal){
  return api(path,{method:'POST',signal,headers:{'Content-Type':'application/json','X-CSRF-TOKEN':csrf},body:JSON.stringify(data)});
 }
 function securityWatch(refresh){
  const path='/api/ram/security-group-alerts';
  return refresh?postLive(path,{}):api(path,{signal:AbortSignal.timeout(15000)});
 }
 return {securityWatch,companyDashboard,pipeline:input=>postLive('/api/pipeline/batches',input),directMember,permissionHistory,myHistory,keyDetails,personalKeys,personalKeyCards,archivedCards,identitySummary,removeIdentityButton,teamDetail,teamForm,teamRecord,isOwner,ramApply,ramChange,personalAk,livePanel,groupRoles,deliveryRole,deliveryCards,viewerPicker,flow,reveal,notices,start,send,addProof,aliases,sessionCards};
})();
reviewBridge.start().catch(()=>{app.textContent='加载失败，请刷新或重新登录。'});
