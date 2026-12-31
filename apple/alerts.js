// The production bundle runs live queries only, including when no cloud identity is connected.
(() => {
let demo=false,tab=0,examples
const esc=v=>escapeHtml(v)
const options=(values,current)=>values.map(v=>`<option${v===current?' selected':''}>${esc(v)}</option>`).join('')

function securityPanel(host){
  host.innerHTML=`<section class="panel ac-security" data-security-watch>
    <div class="head"><h2>任意来源入站</h2>${demo?'':'<button class="secondary" type="button" disabled>重新检查</button>'}</div>
    <p role="status" class="muted">正在读取检查结果…</p><div data-rule-list></div>
    <small>红色表示开放全部端口，或包含 22、3389。其他任意来源放行标黄。实际公网可达性还取决于网络配置和规则优先级。</small></section>`
  const section=host.firstElementChild,status=section.querySelector('[role=status]'),list=section.querySelector('[data-rule-list]'),refresh=section.querySelector('button')
  let seq=0,filter=0
  function draw({status:s,regions,groups,gaps,rows}){
    if(refresh)refresh.disabled=!state.connected||s.running
    const summary=demo?'演练数据':!state.connected?'云账号未连接':s.running?'正在检查入站规则…':s.failed?'检查失败，请核对云端读取权限':!s.at?'尚未完成检查':''
    status.textContent=[summary,s.at&&`${summary?'上次结果 · ':''}${s.at}（北京时间） · ${regions} 个地域 · ${groups} 个安全组`].filter(Boolean).join('　')
    if(!(s.at||demo)){list.replaceChildren();return}
    const red=rows.filter(r=>r.red).length
    const shown=rows.filter(r=>!filter||r.red===(filter===1))
    list.innerHTML=`${gaps.length?`<details><summary>部分范围未核实（${gaps.length}）</summary><p>${gaps.map(esc).join('、')}</p></details>`:''}
      <div class="ac-risk-filter">${['全部','高危','提醒'].map((label,i)=>`<button type="button" aria-pressed="${filter===i}">${label} ${[rows.length,red,rows.length-red][i]}</button>`).join('')}</div>
      ${shown.map(r=>`<article><strong class="ac-state" data-tone="${r.red?1:3}">${r.red?'高危':'提醒'}</strong>
        <div><strong>${esc(r.name||r.id)}</strong><small>${esc(r.region)}${r.name?' · '+esc(r.id):''}</small></div>
        <div><strong>${esc(r.protocol)} · ${esc(r.ports==='-1/-1'?'全部':r.ports.replace(/^(\d+)\/\1$/,'$1').replace('/','–'))}</strong><small>来源 ${esc(r.source)}</small></div>
        ${r.rule?`<small>${esc(r.rule)}</small>`:''}</article>`).join('')||'<p>已核实范围内暂无匹配规则。</p>'}`
    list.querySelectorAll('button').forEach((b,i)=>b.onclick=()=>{filter=i;draw({status:s,regions,groups,gaps,rows});list.querySelectorAll('button')[i].focus({preventScroll:true})})
  }
  if(demo)return draw(examples.security)
  section.reload=async()=>{
    const id=++seq
    try{
      const report=await reviewBridge.securityWatch(false)
      if(id===seq&&section.isConnected)draw(report)
    }catch{
      if(id!==seq)return
      status.textContent='读取检查结果失败，请重试。'
      list.replaceChildren()
      refresh.disabled=!state.connected
    }
  }
  refresh.onclick=async()=>{
    refresh.disabled=true
    try{await reviewBridge.securityWatch(true);await section.reload()}
    catch{status.textContent='启动检查失败，请重试。';refresh.disabled=false}
  }
  section.reload()
}

function permissionSection(p){
  const entries=demo?examples.permissions(p):[]
  if(!demo){
    const add=(label,row)=>entries.push([label,row.permissionDescription||'等待账号核对'])
    if(!p.root){
      const ram=accountById(state.teamDirectory.find(m=>m.login===p.login)?.id)
      if(ram?.active)add('RAM · '+ram.name,ram)
    }
    for(const k of state.programKeys)if(!k.targetKey&&['Active','Inactive'].includes(k.keyState)&&
      (p.root?k.root===p.root:!k.root&&k.applicant===p.login))add((k.console?'RAM':'AK')+' · '+(k.masked||k.name||'#'+k.id),k)
    for(const a of state.archivedRam||[])if(!a.company&&(p.root?a.root===p.root:!a.root&&a.member===p.login))
      add((a.usage?.endsWith('Ak')?'AK':'RAM')+' · '+a.name,a)
  }
  return `<section class="permission-brief"><strong>权限描述</strong>${entries.map(([label,text])=>`<p>${esc(label)}<br>${esc(text)}</p>`).join('')||'<p>暂无可核对的账号。</p>'}</section>`
}

function mount(){
  const header=app.querySelector('.intro'),live=app.querySelector('[data-account-alerts]'),pending=live.nextElementSibling
  const lab=state.corporate===false&&location.port==='8443'
  if(lab)app.querySelector(':scope > .warning')?.remove()
  else demo=false
  const root=document.createElement('div')
  root.className='ac-center'
  header.after(root)
  const tabs=['账号核对','','行为监控']
  let modes=[]
  function enableExamples(){
    header.insertAdjacentHTML('beforeend','<div class="ac-modes" aria-label="数据来源"><button type="button">测试实况</button><button type="button">演练案例</button></div>')
    modes=header.querySelectorAll('.ac-modes button')
    modes.forEach((b,i)=>b.onclick=()=>{demo=!!i;tab=0;draw()})
  }
  if(lab){
    if(examples)enableExamples()
    else import('./alerts-lab.js?v=1').then(({createExamples})=>{
      if(!root.isConnected||state.corporate||state.role!=='cto')return
      examples=createExamples({esc,options,peoplePanel,riskStrip})
      enableExamples()
      demo=!state.connected&&tab===0
      draw()
    }).catch(()=>notify('演练案例加载失败，当前仅显示测试实况'))
  }
  const tools=document.createElement('div')
  tools.className='ac-tools'
  tools.innerHTML='<input type="search" placeholder="搜索人员、账号或异常原因" aria-label="搜索核对结果"><select aria-label="核对结论"><option>全部结论</option><option>异常</option><option>待确认</option><option>未核实</option></select><small role="status"></small>'
  const findings=live.querySelector('[data-findings]')
  const type=document.createElement('select')
  type.setAttribute('aria-label','核对分类')
  type.innerHTML=options(['全部分类','管理规则不符','信息不同步','归属与核实'])
  tools.lastElementChild.before(type)
  const reasons=[null,/直授|混用|未继承/,/额外|缺少|不符|未继承/,/未绑定|未核实|未完整|没有启用/]
  const summary=document.createElement('div')
  summary.className='ac-live'
  live.insertBefore(summary,findings)
  findings.before(tools)
  tools.hidden=true
  live.onFindings=rows=>{
    liveSummary(summary,rows)
    tools.hidden=!rows.length
    tools.oninput=()=>{
      const term=tools.children[0].value.trim().toLowerCase(),select=tools.children[1]
      let count=0
      rows.forEach((row,i)=>{
        const group=reasons[type.selectedIndex]
        const match=(!group||row.reasons.some(reason=>group.test(reason)))&&(!select.selectedIndex||select.value===row.level)&&[row.owner,row.name,...row.reasons].join(' ').toLowerCase().includes(term)
        findings.children[i].hidden=!match
        if(match)count++
      })
      tools.lastElementChild.textContent=count?'匹配 '+count+' 个账号':'无匹配账号'
    }
    tools.oninput()
  }
  function draw(){
    live.hidden=pending.hidden=demo||tab!==0
    modes.forEach((b,i)=>b.setAttribute('aria-pressed',demo===!!i))
    header.querySelector('p').textContent=demo?'演练数据，刷新后重置。不会修改云权限或发送消息。':tab===2?'仅统计工作台可见的交付与云执行记录，尚未接入全量云审计。':'每小时核对账号权限，待核查事项包括订单、交付与云端执行记录。'
    const available=demo?[...examples.tabs.keys(),5]:[0,5,2]
    root.innerHTML=`<div class="ac-tabs" aria-label="告警分类">${available.map(i=>`<button type="button" ${i===5?'data-security-tab':''} aria-pressed="${tab===i}">${i===5?'安全组'+(!demo&&state.securityGroups?.count?' '+state.securityGroups.count:''):demo?examples.tabs[i]:tabs[i]}</button>`).join('')}</div><div class="ac-content"></div>`
    root.querySelectorAll('.ac-tabs button').forEach((b,i)=>b.onclick=()=>{tab=available[i];draw();root.querySelectorAll('.ac-tabs button')[i].focus({preventScroll:true})})
    const content=root.lastElementChild
    if(tab===5){
      if(!demo)header.querySelector('p').textContent='每小时检查各地域安全组，仅在工作台提醒。'
      securityPanel(content)
    }else if(demo)examples.inbox(content,tab)
    else if(tab===2)peoplePanel(content,livePeople())
  }
  draw()
}

const risks=['可覆盖','可删除','范围过大']
function riskStrip(root,entries,live){
  const sets=risks.map(()=>[])
  for(const entry of entries){
    const [, , ,action,resource]=entry
    const pattern=action.toLowerCase()
    const match=op=>{
      // Match short RAM action globs without constructing regular expressions from policies.
      let prev=[true]
      for(const c of pattern){
        const next=[c==='*'&&prev[0]]
        for(let i=1;i<=op.length;i++)next[i]=c==='*'?next[i-1]||prev[i]:prev[i-1]&&(c==='?'||c===op[i-1])
        prev=next
      }
      return prev[op.length]
    }
    const put=match('oss:putobject'),remove=match('oss:deleteobject')
    if(put)sets[0].push(entry)
    if(remove)sets[1].push(entry)
    if((put||remove)&&(resource==='*'||/^(?:acs:oss:[^:]*:[^:]*:)?[^/]+\/\*$/.test(resource)))sets[2].push(entry)
  }
  root.innerHTML=`<div class="ac-risk"><div><h2>权限总览</h2><small>${live?'仅本轮异常账号的可读策略':'点击查看授权归属和范围'}</small></div>${risks.map((r,i)=>`<button type="button" data-risk="${i}">${r}<strong>${sets[i].length}</strong> ›</button>`).join('')}</div>
    <p>按 OSS Allow 操作与资源组合计数。覆盖、删除为潜在能力，仍需核对条件、拒绝规则和桶侧保护。</p>`
  root.querySelectorAll('button').forEach((b,i)=>b.onclick=()=>{
    openDialog(risks[i]+' · 授权明细',`<div class="ac-detail"><small>${live?'仅核对报告中可读的 Allow，缺少策略不代表无风险。':'演练样例'}　同一条授权可命中多类风险。</small>`+
      (sets[i].map(([owner,account,source,action,path,conditional])=>`<div class="ac-evidence"><strong>${esc(owner)}　${esc(account)}</strong><p>${esc(source)}</p><p>${esc(action)}　${esc(path)}${conditional?'（有条件）':''}</p></div>`).join('')||'<p>当前可读范围未找到匹配项。</p>')+'</div>')
  })
}
const many=v=>v==null?[]:Array.isArray(v)?v:[v]
function liveSummary(root,rows){
  root.replaceChildren()
  if(!rows.length)return
  const entries=[]
  for(const r of rows){
    const sources=[...(r.report?.sources||[]),{policies:r.resources,resource:true}]
    for(const s of sources){
      if(s.membership==='missing'||s.membership==='unknown')continue
      for(const p of s.policies||[]){
        if(p.status==='missing'||p.status==='unknown')continue
        for(const stmt of many(p.document?.Statement)){
          if(stmt?.Effect!=='Allow')continue
          for(const a of many(stmt.Action))for(const path of many(stmt.Resource)){
            if(typeof a!=='string'||typeof path!=='string'||!/^oss:|[?*]/i.test(a))continue
            if(path!=='*'&&!path.startsWith('acs:oss:'))continue
            entries.push([r.owner||'未归属',r.name,[s.resource?p.resourceGroup:s.label||s.group||'直接授权',p.key].join(' / '),a,path,!!stmt.Condition])
          }
        }
      }
    }
  }
  riskStrip(root,entries,true)
}
function livePeople(){
  const rows=new Map()
  for(const member of state.teamDirectory){
    const {id,login,name}=member,ram=accountById(id)
    const accounts=ram?.active?[ram.name]:[]
    for(const k of reviewBridge.personalKeys(login))accounts.push(k.masked||k.name)
    for(const k of state.archivedRam||[])if(!k.company&&!k.root&&k.member===login)
      accounts.push(k.name,...(k.keys||[]).map(x=>x.masked))
    rows.set(login,{name:name||login,login,accounts:accounts.filter(Boolean),person:member.supported?ram?.person:null,records:[],alerts:[]})
  }
  function record(actor,at,label,cloud,pending=false){
    if(!actor||actor==='system'||!Number.isFinite(at)||at<=0)return
    rows.get(actor)?.records.push({at,label,cloud,pending})
  }
  for(const batch of projects)for(const e of batch.timeline||[])
    record(e.actorId,e.at,e.label+' · '+batch.batch,false)
  for(const job of state.executions||[])
    record(job.actor,Date.parse(job.started.replace(' ','T')+'Z'),job.family+' · '+job.state,true,job.state==='需核对')
  return [...rows.values()]
}
function monitoredProjects(){
  if(demo)return examples.projects()
  return state.groupDirectory.map(({root,name})=>{
    const grants=ossRequests.filter(g=>g.root===root)
    const keys=state.programKeys.filter(k=>k.root===root)
    const accounts=keys.filter(k=>!k.targetKey&&!k.console&&k.masked&&k.keyState!=='Deleted').map(k=>k.masked)
    for(const a of state.archivedRam||[])if(a.root===root&&!a.company&&a.usage==='projectAk')
      accounts.push(...(a.keys||[]).map(k=>k.masked))
    const records=[]
    for(const row of [...grants,...keys]){
      const dt=row.at||row.created
      const at=typeof dt==='string'?Date.parse(dt.replace(' ','T')+'+08:00'):dt
      if(Number.isFinite(at))records.push({at,label:(row.console?'项目 RAM':keys.includes(row)?'项目 AK':'组权限')+' · '+row.status})
    }
    const batches=new Set([...grants.map(g=>g.deliveryBatch),...keys.map(k=>k.batch)].filter(Boolean))
    for(const batch of projects)if(batches.has(batch.batch))for(const e of batch.timeline||[])
      if(Number.isFinite(e.at))records.push({at:e.at,label:e.label+' · '+batch.batch,cloud:true})
    return {root,name,login:'#'+root,accounts,records,alerts:[]}
  })
}
function peoplePanel(host,rows){
  const groups=monitoredProjects()
  for(const p of [...rows,...groups])p.records.sort((a,b)=>b.at-a.at)
  const labels=demo?['全部状态','需关注','正常','暂无记录']:['全部状态','需核对','有记录','暂无记录']
  host.innerHTML=`<div class="ac-tools"><input type="search" aria-label="搜索监控人员" placeholder="搜索人员、项目、账号或 AK 尾号"><select aria-label="人员状态">${options(labels)}</select></div>
    <section class="ac-projects"><h2>项目 <small></small><span hidden><button type="button" aria-label="上一组项目">‹</button><button type="button" aria-label="下一组项目">›</button></span></h2><div class="ac-roster"></div></section>
    <section class="ac-people"><h2>人员 <small></small></h2><div class="ac-roster"></div></section>`
  const [search,filter]=host.firstElementChild.children
  const strip=host.querySelector('.ac-projects .ac-roster'),nav=host.querySelector('.ac-projects h2 span')
  function syncNav(){
    nav.hidden=strip.scrollWidth<=strip.clientWidth+1
    nav.firstElementChild.disabled=strip.scrollLeft<1
    nav.lastElementChild.disabled=strip.scrollLeft+strip.clientWidth>=strip.scrollWidth-1
  }
  Array.from(nav.children).forEach((button,i)=>button.onclick=()=>strip.scrollBy({left:(i?1:-1)*strip.clientWidth}))
  strip.onscroll=syncNav
  new ResizeObserver(syncNav).observe(strip)
  function render(){
    draw(host.children[1],groups,'项目')
    draw(host.children[2],rows,'人员')
    syncNav()
  }
  function draw(section,items,kind){
    const grid=section.lastElementChild,count=section.querySelector('small')
    const term=search.value.trim().toLowerCase()
    const matches=[]
    for(const p of items){
      const attention=p.records.some(r=>r.pending)||p.alerts.some(e=>e.status!=='已关闭'&&(p.root||!e.target.includes('项目 AK')))
      const status=attention?1:p.records.length?2:3
      if(filter.selectedIndex&&filter.selectedIndex!==status)continue
      if(![p.name,p.login,...p.accounts].join(' ').toLowerCase().includes(term))continue
      matches.push({p,status})
    }
    count.textContent=matches.length===items.length?items.length:matches.length+' / '+items.length
    grid.innerHTML=matches.map(({p,status})=>{
      const last=p.records[0]
      const subtitle=p.root?[p.login,p.accounts.length+' 把项目 AK'].filter(Boolean).join(' · '):p.login||p.accounts[0]||'未绑定账号'
      return `<button type="button" class="ac-member" aria-haspopup="dialog">
        <span class="ac-initial" aria-hidden="true">${esc(Array.from(p.name)[0])}</span>
        <strong>${esc(p.name)}</strong><span class="ac-state" data-tone="${status}">${labels[status]}</span>
        <small>${esc(subtitle)}</small>
        <span class="ac-recent"><span>${last?esc(last.label):'暂无可见操作'}</span>${last?`<time>${eventTime(last.at)}</time>`:''}</span></button>`
    }).join('')
    Array.from(grid.children).forEach((b,i)=>b.onclick=()=>personDetail(matches[i].p,render))
    if(!matches.length)grid.innerHTML=`<p class="ac-empty">${items.length?'没有匹配的':'暂无可见'}${kind}</p>`
  }
  search.oninput=filter.onchange=render
  render()
  return render
}
function eventTime(at){
  return timelineTimeFormat.format(at).slice(5,16)
}
function weeklyChart(box,days,series,unit,labels){
  const buttons=box.querySelectorAll('button')
  const plot=box.querySelector('.traffic-plot'),readout=box.querySelector('.traffic-readout')
  const format=n=>n.toLocaleString('zh-CN',{maximumFractionDigits:3})+' '+unit
  box.querySelector('.traffic-axis').innerHTML=days.map(d=>`<span>${d.slice(5)}</span>`).join('')
  buttons.forEach((b,i)=>{
    const samples=series[i]
    b.textContent=labels[i]+' '+format(samples.reduce((a,v)=>a+v,0))
    b.onclick=()=>{
      buttons.forEach(k=>k.setAttribute('aria-pressed',k===b))
      box.dataset.series=i
      plot.classList.remove('inspecting')
      window.appleCurve(plot,samples.map(sum=>({sum,count:1})),box.querySelector('strong').textContent+' · '+labels[i],
        'fade-'+box.dataset.chart,readout,j=>[days[j].slice(5)+' 北京时间',format(samples[j])])
    }
  })
  buttons[0].click()
}
function chart(title,key){
  return `<section class="ac-week" data-chart="${key}"><strong>${title}</strong>
    <div class="ac-series"><button type="button"></button><button type="button"></button><button type="button"></button></div>
    <div class="traffic-plot"></div><div class="traffic-axis"></div><div class="traffic-readout"></div></section>`
}
async function trafficWeek(host,p,days){
  function message(text){
    host.innerHTML='<strong>近七天流量</strong><p role="status"></p>'
    host.lastElementChild.textContent=text
  }
  message('正在核对 OSS 下载量…')
  try{
    let internet=p.internet,internal=p.internal
    if(!demo){
      const query=new URLSearchParams(p.root?{root:p.root}:{member:p.login})
      const response=await fetch('/api/ram/weekly-traffic?'+query,{cache:'no-store',signal:AbortSignal.timeout(45000)})
      if(response.status===401){location.replace('/apple/login.html');return}
      if(!response.ok)throw Error()
      const data=await response.json()
      if(data.status)return message(data.status)
      if(data.first!==days[0]||![data.internet,data.internal].every(a=>Array.isArray(a)&&a.length===7&&a.every(n=>Number.isSafeInteger(n)&&n>=0)))throw Error()
      internet=data.internet
      internal=data.internal
    }
    if(!internet.length)return message('近七天未匹配到 OSS 下载记录')
    const total=internet.map((n,i)=>n+internal[i])
    const scale=demo?0:Math.min(5,Math.floor(Math.log10(Math.max(...total,1))/3))
    const series=[total,internet,internal].map(line=>line.map(n=>n/1000**scale))
    host.innerHTML=chart('近七天流量','downloads')
    weeklyChart(host.firstElementChild,days,series,demo?'GB':['B','KB','MB','GB','TB','PB'][scale],['下载','公网','内网'])
  }catch{message('流量查询失败，请重新打开详情重试。')}
}
function personDetail(p,refresh,replace=false){
  const now=serverNow()
  const days=Array.from({length:7},(_,i)=>beijingDate(now-(6-i)*calendarDay))
  const total=p.total||days.map(()=>0),second=p.flagged||days.map(()=>0)
  if(!demo)for(const r of p.records){
    const i=days.indexOf(beijingDate(r.at))
    if(i<0)continue
    total[i]++
    if(r.cloud)second[i]++
  }
  const sum=a=>a.reduce((x,y)=>x+y,0)
  const personal=p.alerts.filter(e=>p.root||!e.target.includes('项目 AK'))
  const ips=[...new Set(personal.flatMap(e=>e.ips||[]))]
  const legend=demo?['常规','需关注']:p.root?['权限','交付']:['交付','云执行']
  const metrics=[['近七日记录',sum(total)],['活跃天数',total.filter(Boolean).length],[legend[1]+'记录',sum(second)]]
  const subject=p.root?'项目':'个人'
  openDialog(subject+'行为详情',`<div class="ac-detail ac-profile">
    <div><h3>${esc(p.name)}</h3><p>${esc([p.login,...p.accounts].filter(Boolean).join(' · ')||'未绑定账号')}</p></div>
    <div class="ac-measures">${metrics.map(([key,n])=>`<div>${key}<strong>${n}</strong></div>`).join('')}</div>
    ${sum(total)?chart('近七天活动','activity'):'<section><strong>近七天活动</strong><p>近七天暂无可见操作。</p></section>'}
    <div data-weekly-traffic></div>
    ${permissionSection(p)}
    <section><strong>最近操作</strong>${p.records.slice(0,5).map(r=>`<p>${eventTime(r.at)}　${esc(r.label)}</p>`).join('')||'<p>暂无记录</p>'}</section>
    ${ips.length?`<details><summary>来源 IP（${ips.length}）</summary>${ips.map(x=>`<p>${esc(x)}</p>`).join('')}</details>`:''}
    ${p.alerts.length?`<section><strong>关联通知</strong>${p.alerts.map(e=>`<button type="button" class="ac-owner" data-notice="${e.id}"><span>${p.root?'项目':personal.includes(e)?'个人':'负责项目'} · ${esc(e.title)}</span><strong>${e.status} ›</strong></button>`).join('')}</section>`:''}
    <p>${demo?'演练数据。':p.root?'活动按项目权限记录与对应交付时间线汇总。':'活动仅含交付时间线与最近 50 条云执行中可归属本人的记录。'}流量仅统计${p.root?'项目专用':'个人'} AK 在已接入日志中的 OSS 下载。</p>
    ${Number.isInteger(p.person)&&p.person>=0?'<button type="button" class="secondary" data-accounts>前往个人账号查看登录与使用 IP</button>':''}</div>`,demo?{}:{replace,refresh:()=>{
      const next=(p.root?monitoredProjects():livePeople()).find(row=>row.login===p.login)
      if(next){next.records.sort((a,b)=>b.at-a.at);personDetail(next,refresh,true)}
    }})
  const activity=dialog.querySelector('[data-chart="activity"]')
  if(activity)weeklyChart(activity,days,[total,total.map((n,i)=>n-(second[i]||0)),total.map((_,i)=>second[i]||0)],'次',['全部',...legend])
  trafficWeek(dialog.querySelector('[data-weekly-traffic]'),p,days)
  dialog.querySelectorAll('[data-notice]').forEach(b=>b.onclick=()=>examples.detail(p.alerts.find(e=>e.id===b.dataset.notice),refresh))
  const link=dialog.querySelector('[data-accounts]')
  if(link)link.onclick=()=>{
    closeDialog()
    state.person=p.person
    state.query=''
    state.accessTab='people'
    setDemoRoute('access')
  }
}
window.appleAlertCenter={available:()=>javaMode&&ramTest&&state.role==='cto'&&(state.corporate===true||location.port==='8443'),mount}
})()
