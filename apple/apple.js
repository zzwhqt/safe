// /apple/ presentation only. Routes, visibility, dialogs and mutations belong to the workspace.
(() => {
const originalRender = window.inkRender
const all = (q, root=document) => Array.from(root.querySelectorAll(q))
const el = (tag, cls, text) => {
  const node=document.createElement(tag)
  node.className=cls
  if(text!=null)node.textContent=text
  return node
}
const $=s=>document.querySelector(s),paths={
home:'M3 4h7v8H3z M14 4h7v5h-7z M3 16h7v5H3z M14 13h7v8h-7z',
key:'M14 14a6 6 0 1 0-4-4L3 17v4h4v-3h3v-2z M16.5 7.5h.01',
group:'M15 21v-2a5 5 0 0 0-5-5H7a5 5 0 0 0-5 5v2 M12.5 7.5a4 4 0 1 1-8 0 4 4 0 0 1 8 0 M16 4a4 4 0 0 1 0 7.5 M17 14a6 6 0 0 1 5 6',
doc:'M6 3h9l4 4v14H5V3z M14 3v5h5 M9 12h6 M9 16h4',
check:'M8 4H5v17h14V4h-3 M9 2h6v4H9z M8 13l3 3 5-6',
box:'M3 7l9-5 9 5v10l-9 5-9-5z M3 7l9 5 9-5 M12 12v10 M7.5 4.5l9 5',
audit:'M3 11a9 9 0 1 1 2 7 M3 5v6h5 M12 7v6l3 2',shield:'M12 2l8 3v6q0 7-8 11-8-4-8-11V5z M8 12l3 3 5-6',
search:'M18 10a7.5 7.5 0 1 1-15 0 7.5 7.5 0 0 1 15 0 M16 16l5 5',moon:'M21 14.2A9.3 9.3 0 0 1 9.8 3a9.3 9.3 0 1 0 11.2 11.2Z',sun:'M17 12a5 5 0 1 1-10 0 5 5 0 0 1 10 0 M12 1v2m0 18v2M1 12h2m18 0h2M4 4l1 1m14 14 1 1M4 20l1-1M19 5l1-1',
bell:'M4 17h16l-2-4V9a6 6 0 0 0-12 0v4z M10 20q2 3 4 0 M12 2v1',
next:'M9 5l7 7-7 7',close:'M6 6l12 12M6 18L18 6',menu:'M4 6h16M4 12h16M4 18h16',
film:'M2 6h13v12H2z M15 10l7-4v12l-7-4z',cloud:'M6 18a4 4 0 0 1 0-8 6.5 6.5 0 0 1 13 1 3.5 3.5 0 0 1 0 7z',layers:'M2 7l10-5 10 5-10 5z M2 12l10 5 10-5 M2 17l10 5 10-5',
folder:'M2 6a2 2 0 0 1 2-2h5l3 3h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2z M2 10h20',sync:'M4 10a8 8 0 0 1 14-4l2 3M20 4v5h-5M20 14a8 8 0 0 1-14 4l-2-3M4 20v-5h5'}
const icon=(k,c='')=>'<svg class="icon '+c+'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round" aria-hidden="true"><path d="'+paths[k]+'"/></svg>'
const logo='<svg viewBox="0 0 44 44" class="logo" aria-hidden="true"><defs><linearGradient id="lg" x2=".3" y2="1"><stop stop-color="#65caff"/><stop offset="1" stop-color="#0058df"/></linearGradient></defs><rect x="1" y="1" width="42" height="42" rx="12" fill="url(#lg)"/><path d="M22 7L35 12V21Q35 31 22 38Q9 31 9 21V12Z" fill="#fff"/><path d="M22 11L31 14V21Q31 29 22 33Z" fill="#bfe6ff"/><path d="M16 21L20 25L28 17" stroke="#0579ee" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" fill="none"/></svg>'
const root=document.documentElement
const compact=matchMedia('(max-width:1080px)')
const aside=$('aside'), nav=$('aside nav'), top=$('.toolbar'), content=top.parentElement
const routes=[
  ['工作台', ['overview','home'], ['developer-home','home'], ['ceo-home','home']],
  ['身份与访问', ['access','key'], ['groups','group','全部组'], ['permission-review','check']],
  ['数据交付', ['projects','doc'], ['delivery','box']],
  ['安全记录', ['events','audit','CTO 操作记录'], ['alerts','bell'], ['notifications','bell']]
]
const accessViews=['people','groups','inventory','events']
const themeKey='safe.apple.appearance'
let dark=matchMedia('(prefers-color-scheme:dark)').matches
try { dark=(localStorage.getItem(themeKey)|| (dark?'dark':'light'))==='dark' } catch {}
root.classList.toggle('apple-dark',dark)
const menuButton=(name,label)=>{
  const b=el('button','apple-circle')
  b.type='button'
  b.innerHTML=icon(name)
  b.setAttribute('aria-label',label)
  b.title=label
  return b
}
const drawer=menuButton('menu','打开导航')
const overlay=el('div','apple-shade')
const finder=el('dialog','apple-find')
function openNav(show){
  const opened=compact.matches&&show
  root.classList.toggle('apple-open',opened)
  aside.inert=compact.matches&&!opened
  content.inert=opened
  drawer.setAttribute('aria-expanded',String(opened))
  if(opened)$('.apple-close').focus()
}
function setup(){
  const brand=$('.brand')
  brand.innerHTML=logo+'<span>数据安全工作台</span>'
  const close=menuButton('close','关闭导航')
  close.classList.add('apple-close')
  brand.append(close)
  aside.id='apple-sidebar'
  drawer.setAttribute('aria-controls',aside.id)
  drawer.onclick=()=>openNav(true)
  close.onclick=overlay.onclick=()=>{openNav(false);drawer.focus()}
  document.body.append(overlay)
  compact.addEventListener('change',()=>openNav(false))
  openNav(false)
  const pages=all('button',nav)
  for(const [label,...links] of routes){
    const group=el('div','apple-section')
    group.append(el('div','apple-category',label))
    for(const [route,symbol,title] of links){
      const shortcut=!!title
      if(shortcut&&!(state.role==='cto'&&ramTest&&allowedPage('access')))continue
      const b=shortcut?el('button','',title):pages.find(btn=>btn.dataset.page===route)
      if(shortcut){
        b.dataset.page='access'
        b.dataset.appleTab=route
        const mark=el('span','symbol')
        mark.setAttribute('aria-hidden','true')
        b.prepend(mark)
      }
      b.dataset.appleLabel=title||titles[route]
      b.querySelector('.symbol').innerHTML=icon(symbol)
      group.append(b)
    }
    nav.append(group)
  }
  nav.addEventListener('click',e=>{
    const b=e.target.closest('button[data-page]')
    if(!b)return
    if(state.role==='cto'&&b.dataset.page==='access')state.accessTab=b.dataset.appleTab||'people'
    openNav(false)
  })
  const summary=$('.ink-user summary')
  if(summary){
    summary.prepend(el('span','apple-avatar',Array.from(state.userName||state.loginId)[0]))
    const identity=el('span','apple-identity')
    const role=state.role==='developer'?'项目成员':state.role.toUpperCase()
    identity.append(el('strong','',state.userName||state.loginId),
      el('small','',state.loginId.toUpperCase()===role?role:role+' · '+state.loginId))
    identity.title=(state.userName||state.loginId)+'（'+state.loginId+'）'
    summary.querySelector('.chip').replaceWith(identity)
    const bind=el('button','secondary','绑定飞书')
    bind.type='button'
    bind.id='feishu-bind'
    bind.hidden=bind.disabled=true
    $('#change-password').before(bind)
    appleFeishu(bind)
    summary.insertAdjacentHTML('beforeend',icon('next'))
    const foot=$('aside .foot')
    const env=el('div','apple-env',state.corporate?'生产环境':'测试环境')
    foot.before(env)
    aside.append($('.account-control'))
  }
  const theme=menuButton('moon','切换外观')
  function paint(){
    root.classList.toggle('apple-dark',dark)
    theme.setAttribute('aria-label',theme.title=dark?'切换至浅色':'切换至深色')
    theme.innerHTML=icon(dark?'sun':'moon')
  }
  theme.onclick=()=>{
    dark=!dark
    paint()
    try{localStorage.setItem(themeKey,dark?'dark':'light')}catch{}
  }
  paint()
  const search=menuButton('search','搜索工作台')
  search.classList.add('apple-trigger')
  search.insertAdjacentHTML('beforeend','<span>搜索工作台</span><kbd>⌘ K</kbd>')
  search.onclick=showFinder
  top.prepend(drawer,el('span','apple-prefix','工作台'))
  top.append(search,theme)
  const notices=state.role==='developer'?'notifications':'alerts'
  if(allowedPage(notices)){
    const bell=menuButton('bell',titles[notices])
    bell.classList.add('apple-bell')
    bell.dataset.page=notices
    top.append(bell)
  }
  finder.setAttribute('aria-label','搜索工作台')
  finder.innerHTML='<div class="apple-query">'+icon('search')+'<input type="search" autocomplete="off" placeholder="'+(state.role==='cto'?'姓名、账号、AK 尾号、组或订单':'搜索可见页面、订单、交付')+'" aria-label="搜索工作台"><button type="button">取消</button></div><div class="apple-hits"></div>'
  document.body.append(finder)
  finder.querySelector('button').onclick=()=>finder.close()
  finder.addEventListener('close',()=>$('.apple-hits').replaceChildren())
  finder.querySelector('input').oninput=find
  finder.querySelector('input').onkeydown=e=>{
    if(e.key==='Enter'&&!e.isComposing)$('.apple-hits button')?.click()
    if(e.key==='ArrowDown')$('.apple-hits button')?.focus()
  }
  document.addEventListener('keydown',e=>{
    if(e.key==='Escape'&&root.classList.contains('apple-open'))close.click()
    if((e.metaKey||e.ctrlKey)&&e.key.toLowerCase()==='k'&&!$('dialog[open]')){
      e.preventDefault()
      showFinder()
    }
  })
  top.classList.add('apple-ready')
}
function showFinder(){
  openNav(false)
  $('.apple-query input').value=''
  find()
  finder.showModal()
  $('.apple-query input').focus()
}
function find(){
  const term=$('.apple-query input').value.trim().toLowerCase().replaceAll('•','*')
  const results=$('.apple-hits')
  results.replaceChildren()
  const add=(label,info,select,lookup='')=>{
    if(results.childElementCount>=32||!(label+' '+info+' '+lookup).toLowerCase().includes(term))return
    const b=el('button','')
    b.append(el('span','',label),el('small','',info))
    b.onclick=()=>{finder.close();select()}
    results.append(b)
  }
  for(const b of all('button:not([hidden])',nav))add(b.dataset.appleLabel,'页面',()=>b.click())
  if(term){
    if(state.role==='cto'&&ramTest&&allowedPage('access')){
      add('云身份与绑定','页面',()=>{state.accessTab='inventory';setDemoRoute('access')})
      for(const {p,i,m,lookup} of directoryPeople()){
        add(p.name,'人员 · '+m.login,()=>{
          state.person=i
          state.query=''
          state.accessTab='people'
          setDemoRoute('access')
        },lookup)
      }
      for(const group of currentProjects())add(group.name,'组 · '+group.ids.length+' 位成员',()=>{
        state.accessTab='groups'
        setDemoRoute('access')
        const entry=all('#app .access-card[data-group-detail]').find(b=>b.dataset.groupDetail===String(group.id))
        if(entry)entry.click()
        else notify('组信息已变化，请重新搜索')
      })
    }
    if(allowedPage('projects'))for(const p of deliveryApplicationProjects())add(p.name,'订单 · '+p.customer,()=>openProjectDetail(p.id))
    if(allowedPage('delivery'))for(const {project:p} of visibleProjects())add(p.title,'交付 · '+p.batch,()=>{
      const current=visibleProjects().find(row=>row.project===p)
      if(current)openDeliveryDetail(current.index)
      else notify('交付记录已更新，请重新搜索')
    })
  }
  if(!results.childElementCount)results.append(el('p','muted','没有找到相关结果'))
}
function updateNav(){
  const url=new URL(location.href)
  const view=state.role==='cto'&&state.page==='access'&&ramTest?state.accessTab:null
  if(view&&view!=='people'&&accessViews.includes(view))url.searchParams.set('view',view)
  else url.searchParams.delete('view')
  if(url.href!==location.href)history.replaceState(null,'',url)
  for(const group of all('.apple-section',nav))group.hidden=!group.querySelector('button:not([hidden])')
  const tab=['events','groups'].includes(state.accessTab)?state.accessTab:''
  for(const b of all('[data-page="access"]',nav)){
    if(state.page==='access'&&(b.dataset.appleTab||'')===tab)b.setAttribute('aria-current','page')
    else b.removeAttribute('aria-current')
  }
  const current=nav.querySelector('[aria-current=page]')
  if(current)$('#crumb').textContent=current.dataset.appleLabel
  $('.apple-bell')?.classList.toggle('apple-dot',!!nav.querySelector('[data-nav-unread]:not([hidden])'))
  if(finder.open)find()
}
// Limit each tangent to its neighbouring slopes so smoothing cannot add peaks.
function trafficCurve(plot,bins,peak,gradient){
  const y=bins.map(b=>b.count?100-(peak?b.sum/peak*100:0):null)
  const slope=y.map((v,i)=>{
    if(v==null||y[i-1]==null||y[i+1]==null)return 0
    const a=v-y[i-1],b=y[i+1]-v
    return a*b>0?2*a*b/(a+b):0
  })
  let line='',area=''
  for(let i=0;i<y.length;i++){
    if(y[i]==null)continue
    const start=i
    let path=`M${i+.5} ${y[i]}`
    while(y[i+1]!=null){
      const x=i+.5
      path+=`C${x+1/3} ${y[i]+slope[i]/3} ${x+2/3} ${y[i+1]-slope[i+1]/3} ${x+1} ${y[i+1]}`
      i++
    }
    if(i===start)line+=path+'h0'
    else{
      line+=path
      area+=path+`V100H${start+.5}Z`
    }
  }
  plot.innerHTML=`<svg aria-hidden="true" viewBox="0 0 ${bins.length} 100" preserveAspectRatio="none">
    <defs><linearGradient id="${gradient}" x2="0" y2="100%" gradientUnits="userSpaceOnUse">
      <stop stop-color="currentColor" stop-opacity=".28"/><stop offset="1" stop-color="currentColor" stop-opacity=".02"/>
    </linearGradient></defs>
    <path fill="url(#${gradient})" d="${area}"/>
    <path fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" vector-effect="non-scaling-stroke" d="${line}"/>
  </svg>`
  return y
}
window.appleCurve=(plot,bins,label,gradient,readout,reading)=>{
  const heights=trafficCurve(plot,bins,Math.max(...bins.map(b=>b.sum)),gradient)
  const cursor=el('div','traffic-cursor'),tip=el('div','traffic-tip')
  tip.setAttribute('aria-hidden','true')
  plot.append(cursor,tip)
  let current=bins.findLastIndex(b=>b.count)
  plot.tabIndex=0
  plot.setAttribute('role','slider')
  plot.setAttribute('aria-label',label)
  plot.setAttribute('aria-valuemin','0')
  plot.setAttribute('aria-valuemax',bins.length-1)
  function inspect(i){
    current=Math.min(bins.length-1,Math.max(0,i))
    const x=(current+.5)/bins.length*100
    plot.style.setProperty('--x',x+'%')
    cursor.style.setProperty('--y',heights[current]+'%')
    cursor.classList.toggle('absent',heights[current]==null)
    const [range,amount]=reading(current)
    readout.replaceChildren(el('span','',range),el('strong','',amount))
    tip.replaceChildren(el('span','',range),el('strong','',amount))
    tip.classList.toggle('below',heights[current]<50)
    plot.setAttribute('aria-valuenow',current)
    plot.setAttribute('aria-valuetext',range+' '+amount)
  }
  plot.onpointerdown=plot.onpointermove=e=>{
    const rect=plot.getBoundingClientRect()
    inspect(Math.floor((e.clientX-rect.left)/rect.width*bins.length))
    plot.classList.add('inspecting')
  }
  plot.onpointerleave=plot.onpointercancel=()=>plot.classList.remove('inspecting')
  plot.onkeydown=e=>{
    const i={ArrowLeft:current-1,ArrowRight:current+1,ArrowUp:current+1,ArrowDown:current-1,Home:0,End:bins.length-1}[e.key]
    if(typeof i==='number'){e.preventDefault();inspect(i)}
  }
  inspect(current)
}
// Group only after the API has checked and de-duplicated the samples.
window.appleTraffic=(box,value)=>{
  const rows=[['公网流出','UserInternetSend'],['内网流出','UserIntranetSend']]
  const interval=(value.periodSeconds||60)*1000
  const hourly=interval===3600000
  const slots=(value.through-value.since)/interval
  const step=hourly?(slots===168?1:24):slots===60?1:slots===360?5:30
  const date=t=>timelineTimeFormat.format(t).slice(5,10)
  const time=t=>timelineTimeFormat.format(t).slice(11,16)
  const bytes=n=>{
    if(!Number.isFinite(n))return '暂无数据'
    const unit=Math.min(5,Math.floor(Math.log10(Math.max(1,n))/3))
    return (n/1000**unit).toLocaleString('zh-CN',{maximumFractionDigits:2})+' '+['B','KB','MB','GB','TB','PB'][unit]
  }
  const graph=el('div','apple-graph')
  const tabs=el('div','traffic-totals'), detail=el('div','traffic-detail')
  const stamp=el('small','traffic-time','查询至 '+timelineTimeFormat.format(value.through).slice(5,16)+' 北京时间')
  graph.append(tabs,detail,stamp)
  const buttons=rows.map(([label,key],index)=>{
    const button=el('button','traffic-total')
    button.type='button'
    const samples=value.samples?.[key]||[]
    const count=samples.filter(Number.isFinite).length
    const complete=count===slots
    button.append(el('span','',label+(count&&!complete?'（部分）':'')),
      el('strong','',Number.isFinite(value[key])?bytes(value[key]):'—'))
    if(!count)button.append(el('small','',typeof value[key]==='string'?value[key]:'暂无读数'))
    button.disabled=!count
    button.onclick=()=>show(index)
    tabs.append(button)
    return button
  })
  function show(index){
    buttons.forEach((b,i)=>b.setAttribute('aria-pressed',String(index===i)))
    box.dataset.network=String(index)
    detail.replaceChildren()
    if(index<0)return
    const [label,key]=rows[index],samples=value.samples[key]
    const bins=[]
    for(let i=0;i<samples.length;i+=step){
      const part=samples.slice(i,i+step).filter(Number.isFinite)
      bins.push({count:part.length,sum:part.reduce((a,b)=>a+b,0)})
    }
    const peak=Math.max(...bins.map(b=>b.sum))
    const plot=el('div','traffic-plot'),axis=el('div','traffic-axis'),readout=el('div','traffic-readout')
    const caption=el('div','traffic-caption')
    if(hourly){
      const average=samples.every(Number.isFinite)?bytes(value[key]*24/slots):'—'
      caption.append(el('span','','日均 '+average),el('span','',(step===1?'小时':'24 小时')+'峰值 '+bytes(peak)))
    }else caption.append(el('span','','每 '+step+' 分钟流出量'),el('span','','最高 '+bytes(peak)))
    for(const fraction of [0,.25,.5,.75,1])axis.append(el('span','',(hourly?date:time)(value.since+slots*interval*fraction)))
    window.appleCurve(plot,bins,label+'分时读数','traffic-fade',readout,current=>{
      const {sum,count}=bins[current],end=value.since+(current+1)*step*interval
      const start=end-step*interval
      const range=(hourly||slots===1440?date(start)+' ':'')+time(start)+' – '+(date(start)!==date(end)?date(end)+' ':'')+time(end)
      const amount=count?bytes(sum)+(count<step?'（部分）':''):'暂无数据'
      return [range,amount]
    })
    detail.append(caption,plot,axis,readout)
    const missing=slots-samples.filter(Number.isFinite).length
    if(missing)detail.append(el('small','traffic-gap','缺少 '+missing+(hourly?' 小时':' 分钟')+'读数，仅汇总已返回的数据。'))
  }
  const selected=Number(box.dataset.network)
  show(buttons[selected]&&!buttons[selected].disabled?selected:buttons.findIndex(b=>!b.disabled))
  box.replaceChildren(graph)
}
function summarySection(label,page){
  const panel=el('section','panel')
  const head=el('div','head')
  const link=el('button','apple-link',page==='access'?'查看明细':'查看全部')
  link.dataset.page=page
  link.insertAdjacentHTML('beforeend',icon('next'))
  head.append(el('h2','',label),link)
  panel.append(head)
  return panel
}
function identities(){
  const panel=summarySection('个人身份登记','access')
  panel.classList.add('apple-identities')
  panel.querySelector('button').onclick=()=>{state.accessTab='people'}
  const members=directoryPeople()
  const items=[['RAM 与 AK 均已登记','--mint',0],['仅登记一项','--orange',0],['均未登记','--purple',0]]
  for(const m of members)items[m.ram&&m.ak?0:m.ram||m.ak?1:2][2]++
  const donut=el('div','apple-donut')
  const center=el('div','')
  center.append(el('strong','',members.length),el('small','','成员'))
  donut.append(center)
  let angle=0
  const arcs=[]
  for(const [,color,n] of items){
    if(!n)continue
    const start=angle
    angle+=n/members.length*360
    const gap=members.length>n?Math.min(3,(angle-start)/8):0
    arcs.push('var('+color+') '+start+'deg '+(angle-gap)+'deg, var(--panel) '+(angle-gap)+'deg '+angle+'deg')
  }
  if(arcs.length)donut.style.background='conic-gradient('+arcs.join(',')+')'
  panel.append(donut)
  for(const [label,color,n] of items){
    const row=el('div','apple-legend',label)
    row.style.setProperty('--dot','var('+color+')')
    row.append(el('strong','',n))
    panel.append(row)
  }
  return panel
}
function accessLayout(){
  const tabs=$('#app .archive-tabs')
  if(!tabs)return
  const intro=$('#app .intro')
  const bar=el('div','apple-access-tools')
  tabs.before(bar)
  const actions=el('div','apple-create')
  const member=tabs.querySelector('[data-create-member]'), team=tabs.querySelector('[data-create-team]')
  member.className='primary'
  team.className='secondary'
  actions.append(team,member)
  bar.append(tabs,actions)
  const shortLabels={people:'人员',groups:'全部组',inventory:'云身份',events:'操作记录'}
  for(const b of all('[data-archive-tab]',tabs)){
    b.setAttribute('aria-label',b.textContent)
    b.replaceChildren(el('span','apple-long',b.textContent),el('span','apple-short',shortLabels[b.dataset.archiveTab]||b.textContent))
  }
  const link=intro.querySelector('button')
  link.className='apple-link'
  link.insertAdjacentHTML('beforeend',icon('next'))
  const description=intro.querySelector('p')
  if($('[data-cto-events]')){
    description.textContent='仅列出 CTO 操作，不含员工的凭据下载记录。云端执行情况可在下方核对。'
    $('[data-cto-events] h2').after(description)
  }else if($('[data-inventory]'))$('[data-inventory]').prepend(description)
  else description.remove()
  const input=$('#search')
  if(input){
    const wrap=el('div','apple-person-query')
    wrap.innerHTML=icon('search')
    input.before(wrap)
    wrap.append(input)
    const selected=$('#people [aria-pressed=true]')
    if(selected)$('#people').scrollTop=selected.offsetTop
  }
}
function queue(){
  const panel=summarySection('待我审批','permission-review')
  panel.classList.add('apple-queue')
  // Reuse the exact pending records and delegated dialog actions from the approval page.
  const t=document.createElement('template')
  t.innerHTML=permissionReview()
  const pending=all('[aria-label="待审批"] [data-approval]',t.content)
  for(const b of pending.slice(0,4)){
    b.insertAdjacentHTML('afterbegin','<span class="apple-tile">'+icon('check')+'</span>')
    panel.append(b)
  }
  if(!pending.length)panel.append(el('p','muted','暂无待审批申请'))
  return panel
}
function recentDeliveries(panel){
  panel.classList.add('apple-deliveries')
  panel.querySelector('h2').textContent='交付进度'
  const link=panel.querySelector('.head button')
  link.className='apple-link'
  link.insertAdjacentHTML('beforeend',icon('next'))
  for(const row of all('.row',panel)){
    const b=row.querySelector('[data-open-project]')
    if(!b)continue
    const p=projects[Number(b.dataset.openProject)]
    const item=el('div','apple-delivery')
    b.className='apple-item'
    b.replaceChildren()
    const text=el('span','apple-name')
    text.append(el('strong','',p.title),el('small','',[p.batch,p.sender].filter(Boolean).join('　')))
    b.innerHTML='<span class="apple-tile">'+icon('layers')+'</span>'
    b.append(text)
    if(p.sourceManifest?.source==='pipeline'){
      const progress=el('span','apple-progress')
      const label=hoursRatio(p.packagedHours,p.totalHours)
      progress.append(el('small','',label))
      if(Number.isFinite(p.packagedHours)&&p.totalHours>0){
        const ratio=p.packagedHours/p.totalHours
        progress.append(el('strong','',Number((ratio*100).toFixed(1))+'%'))
        const bar=el('span','apple-track'),fill=el('i','')
        fill.style.width=Math.min(100,Math.max(0,100*ratio))+'%'
        bar.append(fill)
        progress.append(bar)
      }
      progress.title='打包成功时长 / 总批次时长 · '+label
      b.append(progress)
    }else b.append(el('small','apple-volume',p.max+' GB'))
    b.insertAdjacentHTML('beforeend',deliveryStatusLabel(escapeHtml(p.status))+icon('next'))
    const meta=el('details','apple-meta')
    meta.append(el('summary','','交付信息'))
    row.querySelector('.between > .chip')?.remove()
    meta.append(...row.childNodes)
    item.append(b,meta)
    row.replaceWith(item)
  }
}
function dashboard(){
  const traffic=$('[data-company-traffic]'), grid=traffic?.closest('.grid')
  if(!grid)return
  if(!state.connected){
    const totals=el('div','traffic-totals offline')
    for(const label of ['公网流出','内网流出']){
      const item=el('div','traffic-total')
      item.append(el('span','',label),el('strong','','—'))
      totals.append(item)
    }
    traffic.querySelector('[role=status]').before(totals)
  }
  const issues=grid.querySelector(':scope > section'),stack=grid.querySelector('.stack')
  const region=stack.querySelector('form')?.closest('.panel')
  const recent=stack.lastElementChild
  const intro=$('#app > .intro')
  const jump=el('button','primary apple-jump','待核查事项')
  jump.insertAdjacentHTML('afterbegin',icon('shield'))
  jump.onclick=()=>{issues.scrollIntoView({block:'center'});issues.tabIndex=-1;issues.focus({preventScroll:true})}
  intro.append(jump)
  grid.classList.add('apple-dashboard')
  recentDeliveries(recent)
  grid.append(traffic,identities(),recent,queue(),issues)
  if(region)grid.append(region)
  stack.remove()
  grid.after($('#app > .metrics'))
}
window.inkRender=()=>{
  originalRender()
  if(!top.classList.contains('apple-ready')){
    setup()
    const initialView=new URL(location.href).searchParams.get('view')
    if(state.role==='cto'&&ramTest&&state.page==='access'&&initialView!=='people'&&accessViews.includes(initialView)){
      state.accessTab=initialView
      return render()
    }
  }
  updateNav()
  if(state.page==='alerts'&&window.appleAlertCenter?.available())window.appleAlertCenter.mount()
  if(state.role==='cto'&&ramTest&&state.page==='access')accessLayout()
  if(state.role==='cto'&&state.page==='overview')dashboard()
  if(state.page==='permission-review'&&!$('#app h1'))$('#app').prepend(el('h1','','权限审批'))
}
})()
