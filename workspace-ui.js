// 通知、筛选和交付计划只基于当前工作台快照。草稿限当前页面内存。
const readDashboardNotices=new Set(),deletedDashboardNotices=new Set();
const noticeStateKey=id=>currentAccountId()+':'+id;
const isUnreadDashboardNotice=notice=>!readDashboardNotices.has(noticeStateKey(notice.id));
function dashboardNotifications(entries,related,grants,today){
 const notices=[];
 const deadlineNotice=(target,id,title,date)=>{
  const days=dashboardDaysLeft(date,today);
  if(days<=dashboardFollowupDays)notices.push({
   id:target+':'+(target==='delivery'?projects[id]?.batch:id)+':'+date+':'+(serverNow()>deadlineAt(date)?'overdue':days<=deadlineWarningDays?'urgent':'upcoming'),
   key:id,target,title,caption:(target==='project'?'订单':'交付批次')+' · '+dashboardDeadlineLabel(days,date),deadline:date,
   tone:days<=deadlineWarningDays?'urgent':'pending',rank:days<=deadlineWarningDays?0:2,order:-days
  });
 };
 for(const {project} of related){
  if(!project.completion)deadlineNotice('project',project.id,project.name,project.deadline);
 }
 for(const {project:batch,index} of entries){
  const target='delivery',last=batch.timeline.at(-1);
  for(const caption of deliverySessionAlerts(batch))notices.push({
   id:'delivery-session:'+batch.batch+':'+caption,key:index,target,title:batch.title,
   caption,tone:'urgent',rank:0,order:last.at
  });
  if(deliveryNeedsWork(batch))
   deadlineNotice(target,index,batch.title,batch.due);
  if(batch.status==='待审批')notices.push({
   id:'delivery-pending:'+batch.batch+':'+batch.manifest.id,key:index,target,title:batch.title,
   caption:'交付申请待袁日正审批',tone:'pending',rank:2,order:last.at
  });
  if(batch.stage||batch.status==='已停止')notices.push({
   id:'delivery-followup:'+batch.batch+':'+last.sequence,key:index,target,title:batch.title,
   caption:batchStatusHint[batch.stage||batch.status],
   tone:'pending',rank:2,order:last.at
  });
  for(const event of batch.timeline){
   const tone=deliveryDecisionClass(event.label);
   if(!tone)continue;
   notices.push({id:'delivery-decision:'+batch.batch+':'+event.sequence,key:index,target,title:batch.title,
    caption:({'批准交付申请':'交付审批已通过','拒绝交付申请':'交付审批已拒绝','批准 AK 延期':'AK 延期已通过','拒绝 AK 延期':'AK 延期已拒绝'})[event.label],tone,rank:1,order:event.at,at:event.at});
  }
 }
 if(javaMode)for(const r of state.myApplications||[]){
  if(r.family==='grants'||r.status==='已撤回'||r.status==='项目已删除')continue;
  const item=permissionItem(r),refused=['已退回','已驳回','已拒绝'].includes(item.status);
  const at=permissionTime(r.at)||item.at;
  notices.push({id:'permission:'+r.id+':'+item.status,key:r.id,target:'permission',title:item.type+' · #'+r.id,
   caption:item.status,tone:item.pending?'pending':refused?'decision-rejected-text':'decision-approved-text',
   rank:item.pending?2:1,order:at||0,at});
 }
 grants.forEach(grant=>{
  if(grant.status==='已撤回')return;
  const pending=grant.status==='待 CTO 审批';
  const refused=['已退回','已驳回'].includes(grant.status);
  const at=pending?grant.requestedAt:grant.reviewedAt;
  notices.push({id:'permission:'+grant.id+':'+grant.status,key:grant.id,target:'permission',title:accountRequestTypes[grant.operation],
   caption:pending?'权限申请待 CTO 审批':refused?'权限申请已拒绝':'权限申请已通过',
   tone:pending?'pending':refused?'decision-rejected-text':'decision-approved-text',
   rank:pending?2:1,order:at||0,at});
 });
 return notices.filter(notice=>!deletedDashboardNotices.has(noticeStateKey(notice.id)))
  .sort((a,b)=>a.rank-b.rank||b.order-a.order||a.id.localeCompare(b.id));
}
function currentDeveloperNotices(){
 const entries=visibleProjects(),related=developerDashboardProjects();
 return dashboardNotifications(entries,related,state.grants.filter(grant=>grant.person===demoDeveloper().person),beijingDate());
}
let notificationVisitOrder;
let dashboardNoticeLimit=5;
function notificationPage(){
 return intro('通知','查看审批结果、截止提醒和交付状态。')+dashboardNoticeList(currentDeveloperNotices(),true);
}
function dashboardNoticeList(notices,full=false){
 const unread=notices.filter(notice=>!readDashboardNotices.has(noticeStateKey(notice.id)));
 const read=notices.filter(notice=>readDashboardNotices.has(noticeStateKey(notice.id)));
 let shown=unread.slice(0,dashboardNoticeLimit);
 if(full){
  const ranked=[...unread,...read];
  notificationVisitOrder??=[];
  const byId=new Map(ranked.map(notice=>[notice.id,notice]));
  const previousOrder=new Set(notificationVisitOrder);
  notificationVisitOrder.push(...ranked.filter(notice=>!previousOrder.has(notice.id)).map(notice=>notice.id));
  shown=notificationVisitOrder.map(id=>byId.get(id)).filter(Boolean);
 }
 const controls=full?'<button class="secondary" data-notices-read-all '+(unread.length?'':'disabled')+'>全部标为已读</button>'+
  '<button class="secondary" data-notices-delete-read '+(read.length?'':'disabled')+'>删除全部已读</button>':
  '<select aria-label="首页通知展示条数" data-notice-limit>'+[3,5,8].map(limit=>
   '<option value="'+limit+'" '+(limit===dashboardNoticeLimit?'selected':'')+'>显示 '+limit+' 条</option>').join('')+'</select>'+
  '<button class="secondary" data-page="notifications">查看全部</button>';
 return '<section class="panel dashboard-notifications'+(full?'':' dashboard-list-card')+'"><div class="head"><div><h2>'+(full?'通知':'未读通知')+'</h2><small aria-live="polite" data-dashboard-unread="'+
  unread.length+'">未读 '+unread.length+' 条</small></div><div class="dashboard-section-actions">'+controls+'</div></div>'+
  (full?'':'<div class="dashboard-list-body" role="region" aria-label="首页未读通知" tabindex="0">')+
  (shown.length?shown.map(notice=>{
   const destination=notice.target==='project'?' data-project-card="'+escapeHtml(notice.key)+'"':
    notice.target==='delivery'?' data-open-project="'+notice.key+'"':' data-page="access" data-notice-request="'+notice.key+'"';
   const isUnread=!readDashboardNotices.has(noticeStateKey(notice.id));
   return '<button class="dashboard-row dashboard-notice" data-dashboard-notice="'+escapeHtml(notice.id)+'"'+(isUnread?' data-unread':' data-read')+destination+
    (notice.target==='permission'?'':' aria-haspopup="dialog"')+'>'+
    '<span class="dashboard-row-main"><strong class="'+notice.tone+'">'+escapeHtml(notice.caption)+'</strong><small>'+escapeHtml(notice.title)+'</small></span>'+
    '<span class="dashboard-row-end">'+'<small class="dashboard-unread-dot">'+(isUnread?'未读':'已读')+'</small>'+
    (notice.deadline?'<small>'+deadlineTimeMarkup(notice.deadline)+'</small>':notice.at?'<small>'+dashboardDate(beijingDate(notice.at))+'</small>':'')+'</span><span class="access-chevron" aria-hidden="true">›</span></button>';
  }).join(''):'<p class="muted">'+(full?'暂无通知。':'暂无未读通知。')+'</p>')+(full?'':'</div>')+'</section>';
}
const workFilters={
 projects:{buttons:[['all','全部'],['active','交付中'],['pending','待交付'],['stopped','已停止'],['complete','已完成']],placeholder:'搜索订单名称、客户或负责人'},
 delivery:{buttons:[['all','全部'],['active','传输中'],['approval','待审批'],['stopped','已停止'],['complete','已完成'],['rejected','已拒绝'],['withdrawn','已撤回']],placeholder:'搜索交付名称、批次、负责人或审批人'}
};
const workFilterState={projects:{status:'active',query:''},delivery:{status:'active',query:''}};
function matchWorkQuery(query,values){
 const tokens=query.trim().toLowerCase().split(/\s+/).filter(Boolean);
 const searchable=values.filter(Boolean).join(' ').toLowerCase();
 return tokens.every(token=>searchable.includes(token));
}
const workSortLabels={status:'按状态',timeline:'按最新事件时间',created:'按创建时间'};
function workSortOptions(selected,all){
 const keys=all?['status','timeline','created']:['timeline','created'];
 return keys.map(key=>'<option value="'+key+'"'+(key===selected?' selected':'')+'>'+workSortLabels[key]+'</option>').join('');
}
function currentWorkSort(filter){
 return filter.sort??(filter.status==='all'?'status':'timeline');
}
function projectLastEventAt(project){
 return projects.filter(batch=>batch.projectId===project.id).reduce((latest,batch)=>
  Math.max(latest,batchLastEvent(batch)?.at??0),Math.max(project.creation?.at??0,project.completion?.at??0));
}
function workSortComparator(page,sort){
 const isProject=page==='projects';
 const statusOf=isProject?projectFilterStatus:deliveryFilterStatus;
 const statusOrder=workFilters[page].buttons.map(([key])=>key);
 const rank=item=>{const index=statusOrder.indexOf(statusOf(item));return index<0?statusOrder.length:index;};
 const created=isProject?item=>item.creation?.at??0:batchSubmittedAt;
 const recent=isProject?projectLastEventAt:item=>batchLastEvent(item)?.at??0;
 if(sort==='created')return (a,b)=>created(b)-created(a);
 return (a,b)=>(sort==='status'?rank(a)-rank(b):0)||recent(b)-recent(a)||created(b)-created(a);
}
function workFilterBar(page){
 const config=workFilters[page],current=workFilterState[page];
 return '<div class="work-toolbar"><div class="work-filter-buttons" role="group" aria-label="状态筛选">'+config.buttons.map(([key,label])=>
  '<button class="work-filter" data-work-filter="'+key+'" aria-pressed="'+(key===current.status)+'">'+label+'</button>').join('')+'</div>'+
  '<label class="meta"><select aria-label="排序" data-work-sort>'+workSortOptions(currentWorkSort(current),current.status==='all')+'</select></label>'+
  '<label class="work-search"><input type="search" data-work-search aria-label="'+config.placeholder+'" placeholder="'+config.placeholder+'" value="'+escapeHtml(current.query)+'"></label></div>'+
  '<div data-work-results>'+workFilterResults(page)+'</div>';
}
function projectFilterStatus(project){
 if(project.completion)return 'complete';
 const statuses=approvedProjectBatches(project).map(deliveryFilterStatus);
 if(statuses.includes('active'))return 'active';
 if(statuses.includes('stopped'))return 'stopped';
 return statuses.includes('complete')?'active':'pending';
}
function deliveryFilterStatus(batch){
 return workFilters.delivery.buttons.find(([,label])=>label===batch.status)?.[0]??'other';
}
function workFilterResults(page){
 const filter=workFilterState[page],{status,query}=filter;
 const compare=workSortComparator(page,currentWorkSort(filter));
 const statusMatches=value=>status==='all'||status===value;
 let cards;
 if(page==='projects'){
  cards=deliveryApplicationProjects().filter(project=>statusMatches(projectFilterStatus(project))&&matchWorkQuery(query,[project.name,project.customer,project.owner]))
   .sort(compare).map(project=>{
    const status=projectFilterStatus(project),label=workFilters.projects.buttons.find(([key])=>key===status)[1];
    return workCard({title:project.name,subtitle:project.customer+' · 负责人 '+project.owner,
     badge:chip(label),target:'data-project-card="'+project.id+'"',body:projectProgress(project)});
   });
 }else{
  cards=visibleProjects().filter(({project:batch})=>statusMatches(deliveryFilterStatus(batch))&&
   matchWorkQuery(query,[batch.title,batch.name,batch.batch,batch.manifest.source?.id,batch.manifest.source?.key,batch.manifest.source?.batches?.map(b=>b.name+' '+b.id).join(' '),batch.sender,batch.owner,batch.requester,batch.customer,'袁日正',batch.status]))
   .sort((a,b)=>compare(a.project,b.project)).map(({project:batch,index})=>batchWorkCard(batch,index));
 }
 return '<div class="work-grid">'+(cards.join('')||'<p class="muted">没有符合当前筛选条件的'+(page==='projects'?'订单。':'交付批次。')+'</p>')+'</div>';
}
function refreshWorkFilter(){
 const page=state.page;
 const results=app.querySelector('[data-work-results]');
 if(!results||!workFilters[page])return;
 app.querySelectorAll('[data-work-filter]').forEach(button=>button.setAttribute('aria-pressed',String(button.dataset.workFilter===workFilterState[page].status)));
 const filter=workFilterState[page];
 app.querySelector('[data-work-sort]').innerHTML=workSortOptions(currentWorkSort(filter),filter.status==='all');
 results.innerHTML=workFilterResults(page);
}
const deadlineLaneOptions={days:'最近30天',quarter:'最近三个月',year:'最近一年'};
const deadlineLaneRanges={projects:'days',delivery:'days','developer-home':'days','ceo-projects':'days','ceo-delivery':'days'};
const deadlineLaneVisibleRows=3;
const expandedDeadlineLanes=new Set();
function deadlineLaneBounds(today,range){
 const center=new Date(today+'T00:00:00Z');
 if(range==='days')return [center.getTime()-30*calendarDay,center.getTime()+30*calendarDay];
 const months=range==='quarter'?3:12;
 return [-months,months].map(offset=>{
  const year=center.getUTCFullYear(),month=center.getUTCMonth()+offset;
  const daysInMonth=new Date(Date.UTC(year,month+1,0)).getUTCDate();
  return Date.UTC(year,month,Math.min(center.getUTCDate(),daysInMonth));
 });
}
function deadlineLane(page,isProject=page==='projects'){
 const entries=isProject?deliveryApplicationProjects().map(project=>({
  date:project.deadline,title:project.name,completed:project.completion,target:'data-project-card="'+escapeHtml(project.id)+'"'
 })):visibleProjects().filter(({project})=>!['待审批','已撤回','已拒绝'].includes(project.status)).map(({project,index})=>({
  date:project.due,title:project.title,completed:project.completion,progress:laneHourProgress(project),target:'data-open-project="'+index+'"'
 }));
 const dates=new Map();
 for(const entry of entries){
  const day=entry.date.slice(0,10);
  if(!dates.has(day))dates.set(day,[]);
  dates.get(day).push(entry);
 }
 const today=beijingDate(),title=isProject?'订单截止日':'交付截止日',range=deadlineLaneRanges[page];
 const expanded=expandedDeadlineLanes.has(page);
 const [start,end]=deadlineLaneBounds(today,range),columns=[];
 let hiddenCount=0;
 for(let day=start;day<=end;day+=calendarDay){
  const date=new Date(day).toISOString().slice(0,10);
  const current=date===today,days=dashboardDaysLeft(date,today);
  const records=(dates.get(date)||[]).sort((a,b)=>deadlineAt(a.date)-deadlineAt(b.date));
  const items=records.map(({date:cutoff,title,completed,target,progress=''})=>
   '<button type="button" class="deadline-lane-entry '+(!completed&&days>deadlineSoonDays?'deadline-distant':deadlineTone(days,completed))+'" '+target+
   ' title="'+escapeHtml(title)+'" aria-haspopup="dialog"><strong>'+escapeHtml(title)+'</strong><span>'+
   deadlineTimeMarkup(cutoff,true)+' · '+(completed?completionStatus(cutoff,completed):dashboardDeadlineLabel(days,cutoff))+'</span>'+progress+'</button>');
  const firstRows=items.slice(0,deadlineLaneVisibleRows).join('');
  const extraRows=items.slice(deadlineLaneVisibleRows);
  hiddenCount+=extraRows.length;
  const disclosure=extraRows.length?'<div class="deadline-lane-extra">'+extraRows.join('')+'</div>':'';
  columns.push('<div class="deadline-lane-day"'+(current?' data-lane-today':'')+'><h3><time datetime="'+date+'"'+
   (current?' aria-current="date"':'')+'>'+(current?'今天 ':'')+date.slice(5).replace('-','/')+'</time></h3>'+firstRows+disclosure+'</div>');
 }
 const disclosureToggle=hiddenCount?'<button type="button" class="deadline-lane-expand" data-lane-expand-all aria-expanded="'+
  expanded+'" aria-label="'+(expanded?'收起':'展开')+'泳道中超过三条的记录"></button>':'';
 return '<section class="panel deadline-lane" data-deadline-lane="'+page+'" data-lane-kind="'+(isProject?'projects':'delivery')+'" aria-label="'+title+'"><div class="head">'+
  '<h2>'+title+'泳道</h2><div class="deadline-lane-controls"><select class="date-range-control" aria-label="截止日范围" data-lane-range>'+
  Object.entries(deadlineLaneOptions).map(([key,label])=>'<option value="'+key+'" '+(range===key?'selected':'')+'>'+label+'</option>').join('')+
  '</select><button type="button" class="secondary" data-lane-reset>回到今天</button>'+
  '<button type="button" data-lane-direction="-1" aria-label="向左查看截止日">‹</button>'+
  '<button type="button" data-lane-direction="1" aria-label="向右查看截止日">›</button></div></div>'+
  '<div class="deadline-lane-track"'+(hiddenCount&&!expanded?' data-collapsed':'')+' role="region" aria-label="'+title+'，可横向和纵向滚动" tabindex="0">'+
  '<div class="deadline-lane-days">'+columns.join('')+'</div></div>'+disclosureToggle+'</section>';
}
function positionDeadlineLane(lane){
 if(!lane)return;
 const track=lane.querySelector('.deadline-lane-track');
 const today=lane.querySelector('[data-lane-today]');
 if(!track||!today)return;
 track.scrollTo(track.scrollLeft+today.getBoundingClientRect().left-track.getBoundingClientRect().left,0);
}
const deliveryDrafts=new Map();
function rememberDelivery(form){
 if(!form||form.dataset.form!=='new-delivery'||form.elements.previousBatch||!javaMode)return;
 const fields={};
 for(const key of ['title','sender','plannedAt','due','target','readSource','deliveryTags','requestedHours','manifest'])
  if(form.elements[key])fields[key]=form.elements[key].value;
 fields.pipeline=boardFormSnapshots.get(form)?.pipeline;
 fields.viewerMode=form.querySelector('[data-viewer-mode]')?.value;
 fields.viewers=[...form.querySelectorAll('[data-viewer]:checked')].map(el=>el.value);
 deliveryDrafts.set(form.elements.project.value,fields);
}
async function restoreDelivery(form){
 const key=form.elements.project.value,draft=deliveryDrafts.get(key);
 if(!draft||form.elements.previousBatch)return;
 for(const [name,value] of Object.entries(draft))if(name!=='manifest'&&form.elements[name])form.elements[name].value=value;
 const mode=form.querySelector('[data-viewer-mode]');
 if(mode&&draft.viewerMode)mode.value=draft.viewerMode;
 for(const el of form.querySelectorAll('[data-viewer]'))el.checked=draft.viewers.includes(el.value);
 if(draft.pipeline&&state.pipelineVersion!=null){setupPipeline(form,getProject(key),draft.pipeline);return;}
 if(draft.manifest){
  const box=form.querySelector('[data-pipeline]');
  if(box){box.remove();boardSelect(form).closest('label').style.display='';}
  await loadBoardManifests(form);
  if(!form.isConnected||key!==form.elements.project.value)return;
  form.elements.manifest.value=draft.manifest;
  await showBoardManifestSummary(form);
 }
}
function planExcess(order,item,exclude){
 if(!order||!item)return '';
 let bytes=item.bytes??0,hours=item.hours??0;
 for(const b of projects)if(b.projectId===order.id&&b.batch!==exclude&&!['已拒绝','已撤回'].includes(b.status)){
  if(b.sourceManifest?.source!=='pipeline')bytes+=Number(b.sourceManifest?.bytes||0);
  hours+=manifestHours(b);
 }
 const over=[];
 if(item.source!=='pipeline'&&item.source?.source!=='pipeline'&&bytes>order.planBytes)over.push('大小超出 '+formatGb(bytes-order.planBytes));
 if(hours>order.deliveryHours)over.push('工时超出 '+formatHours(hours-order.deliveryHours));
 return over.length?'<p class="decision-rejected-text" role="status">含本次申请，订单计划'+over.join('，')+'。仍可继续。</p>':'';
}
