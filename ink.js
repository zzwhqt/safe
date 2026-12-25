(() => {
 const one = (q, root=document) => root.querySelector(q)
 const all = (q, root=document) => [...root.querySelectorAll(q)]
 let selectedFilter='all'
 const paths = {
  user:'M16 8a4 4 0 1 1-8 0 4 4 0 0 1 8 0ZM4 21v-2a5 5 0 0 1 5-5h6a5 5 0 0 1 5 5v2',
  key:'M14 13a5.5 5.5 0 1 0-3-3L3 18v3h4v-3h3v-2z M17 7h.01',
  clock:'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0ZM12 7v5l3 2',
  search:'M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0ZM16 16l5 5',
  more:'m9 6 6 6-6 6', plus:'M5 12h14M12 5v14',up:'M5 19 19 5M6 5h13v13'
 }
 const svg = k=>'<svg width="20" height="20" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.7" fill="none" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="'+paths[k]+'"/></svg>'
 const make=(tag,name,html='')=>{const el=document.createElement(tag);el.className=name;el.innerHTML=html;return el}
 const appNode=()=>one('#app')
 function filterGroups(field){
  const list=field.closest('.ink-groups')
  const term=field.value.trim().toLowerCase()
  const rows=all('.rights-card',list)
  one('[data-delivery-filter]',list).setAttribute('aria-pressed',String(deliveryOnly))
  for(const row of rows)row.hidden=(deliveryOnly&&!one('[data-delivery-group]',row))||!row.textContent.toLowerCase().includes(term)
  one('.head h2 small',list).textContent=rows.filter(row=>!row.hidden).length
  one('.ink-empty',list).hidden=!rows.length||rows.some(row=>!row.hidden)
 }
 function filterRequests(button){
  const list=button.closest('#permission-requests')
  const pending=button.dataset.inkFilter==='pending'
  all('[data-ink-filter]',list).forEach(b=>b.setAttribute('aria-pressed',String(b===button)))
  const rows=all('[data-my-request]',list)
  for(const row of rows)row.hidden=pending&&!one('.chip.warn',row)
  one('.ink-empty',list).hidden=!pending||rows.some(row=>!row.hidden)
 }
 document.addEventListener('click',e=>{
  const tab=e.target.closest('[data-ink-filter]')
  if(tab){filterRequests(tab);selectedFilter=tab.dataset.inkFilter}
 },true)
 function wrapIntro(){
  const intro=one('.ink-access .intro p')
  if(!intro||intro.children.length)return
  const parts=intro.textContent.split('，')
  if(parts.length===2)intro.replaceChildren(parts[0]+'，',make('br','ink-break'),parts[1])
 }
 const brand=()=>'<svg viewBox="0 0 32 32" width="32" height="32" aria-hidden="true"><path fill="currentColor" d="M16 1 29 6v9c0 7-6 13-13 16C9 28 3 22 3 15V6Z"/><path fill="var(--panel)" d="M9 10h14v3H9zm0 5h14v3H9zm4 5h6v3h-6z"/></svg>数据安全工作台'
 let previous='',search='',deliveryOnly=false
 function design(){
  const main=appNode(), page=state.page
  if(!one('.ink-bar')){
   const aside=one('aside')
   const bar=make('div','ink-bar')
   bar.append(one('.brand'),one('nav'),one('.account-control'))
   aside.prepend(bar)
   one('.brand').innerHTML=brand()
   const account=one('.account-control')
   const person=one('.chip',account)
   if(person && one('#signout',account)){
    const menu=make('details','ink-user')
    const summary=make('summary','')
    summary.append(person)
    const actions=make('div','ink-actions')
    actions.append(...account.children)
    menu.append(summary,actions)
    account.append(menu)
    document.addEventListener('click',e=>{
     if(!summary.contains(e.target))menu.open=false
    })
    menu.addEventListener('keydown',e=>{
     if(e.key==='Escape'){menu.open=false;summary.focus()}
    })
   }
  }
  main.dataset.view=page
  if(previous!==page){search='';deliveryOnly=false;selectedFilter='all'}
  previous=page
  if(page==='ceo-home'&&!one('h1',main))main.prepend(make('h1','ink-home','交付工作台'))
  if(page!=='access'||state.role!=='developer')return
  const intro=one('.intro',main),group=n=>one('[aria-label="'+n+'"]',main)
  const keys=group('个人密钥'),groups=group('所属组'),temp=group('临时权限'),history=one('#permission-requests',main)
  if(!intro||!keys||!groups||!temp)return
  const layout=make('div','ink-access'),left=make('div','ink-identity')
  intro.before(layout)
  layout.append(left,groups)
  left.append(intro,keys,temp)
  wrapIntro()
  keys.classList.add('ink-black')
  const count=one('.head h2 small',keys)
  if(count)count.remove()
  const title=one('.head h2',keys)
  title.append(make('span','ink-provider','阿里云'))
  for(const entry of all('.access-card',keys)){
   const type=one('.access-icon',entry)
   type.innerHTML=svg(entry.matches('[data-personal-key],[data-archive-ak]')?'key':'user')
   one('.access-chevron',entry).innerHTML=svg('more')
  }
  temp.classList.add('ink-temp')
  one('h2',temp).insertAdjacentHTML('afterbegin',svg('clock'))
  groups.classList.add('ink-groups')
  one('[data-oss-new]',groups)?.insertAdjacentHTML('afterbegin',svg('plus'))
  const field=make('label','ink-search',svg('search')+'<input type="search" placeholder="搜索组名或我的身份" aria-label="搜索所属组">')
  const tools=make('div','ink-group-tools','<button type="button" class="secondary" data-delivery-filter>筛选交付组</button>')
  tools.prepend(field)
  one('.head',groups).after(tools)
  const grid=one('.access-grid',groups)
  grid.after(make('p','ink-empty','没有匹配的组'))
  for(const entry of all('.access-card',groups)){
   const meta=one('.access-card-heading small',entry)
   if(!meta)continue
   const pieces=meta.textContent.split(' · ')
   if(entry.dataset.groupDetail&&pieces.length===2){
    meta.textContent=pieces[0]
    const role=make('span','ink-role')
    role.textContent=pieces[1]
    if(role.textContent.includes('负责人'))role.classList.add('ink-owner')
    entry.insertBefore(role,one('.access-chevron',entry))
   }
   one('.access-chevron',entry).innerHTML=svg('more')
  }
  const input=one('input',field)
  one('[data-delivery-filter]',tools).onclick=()=>{deliveryOnly=!deliveryOnly;filterGroups(input)}
  input.value=search;filterGroups(input)
  input.oninput=()=>{search=input.value;filterGroups(input)}
  if(!history||!one('[data-my-request]',history))return
  const head=one('.head',history)
  const filters=make('div','ink-filters','<button data-ink-filter="all">全部</button><button data-ink-filter="pending">待审批</button>')
  head.append(filters)
  history.append(make('p','ink-empty','暂无待审批申请'))
  filterRequests(one('[data-ink-filter="'+selectedFilter+'"]',filters))
  for(const r of all('[data-my-request]',history)){
   const title=one('.dashboard-row-main strong',r)
   const parts=title.textContent.split(' · #')
   if(parts.length===1){const spacer=make('span','ink-no');title.prepend(spacer)}
   if(parts.length===2){title.textContent=parts[0];const num=make('small','ink-no');num.textContent='#'+parts[1];title.prepend(num)}
   one('.access-chevron',r).innerHTML=svg('more')
  }
 }
 window.inkRender=design
})()
