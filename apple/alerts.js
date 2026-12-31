// Test Apple site only. The live security group refresh is a read-only cloud check.
(() => {
const rules = [
  ["P01","个人直授","个人控制台或程序身份存在直接业务 Allow，包括资源组。排除仅 Deny 和项目专用账号的合法直授","重要","核对同类组覆盖，确认后通过原流程清理直授，再核对保护规则"],
  ["P02","登录方式混用","个人控制台账号存在 AK，或个人程序用户可登录控制台。停用历史钥另列","重要","分离用途，核对原身份登录能力和全部密钥状态"],
  ["P03","缺少组继承","已配置同类共享权限，且该身份满足同步条件，实际少成员关系或策略","重要","核对绑定后由有权限的人同步。未开通同类身份、未配置同类组、仅创建空账号不触发"],
  ["P04","额外入组","云上多出不在批准或已确认成员清单内的身份","重要，新增高危能力升紧急","比对加入时间和来源。手动绑定组的历史外部成员先待确认，不自动踢出"],
  ["P05","策略偏差","实际策略新增、缺失、版本变更，或条件、资源、操作超出批准快照","重要，确认未经批准高危扩权为紧急","显示增减差异及影响人数。回读与批准版本一致后复核"],
  ["P06","高危无依据","高危能力缺用途、负责人、审批依据或应有的到期时间","历史待确认，新变更重要","由业务补齐有效依据或收敛权限，仅登记账号归属不能消除风险"],
  ["P07","未归属或未托管","可用账号没有责任归属，或活跃 AK 已确认未托管","重要","逐把确认用途、托管状态。仅账号级托管标记时显示未核实，不判定全部已托管"],
  ["P08","闲置和轮换","建议活跃长期 AK 满 90 天未轮换，或近 30 天确认无使用","预警","核实依赖系统、轮换计划或停用结果。无记录且来源不全不能判闲置"],
  ["P09","到期提醒","有效授权或 AK 距到期 7 天、24 小时，分别提醒一次","预警","续期、回收或核实业务结束。短期授权只发最近适用档，已失效不再提醒将到期"],
  ["P10","到期仍有授权","到期、交付关闭或批准回收后，超过约定处理窗口仍回读到原授权或原钥可用","紧急","核实原来源已经回收。合法独立授权单列，不要求清空所有权限"],
  ["P11","离职或转组残留","有可信离职、停用或移出组记录，仍存在需收回的个人身份、旧组成员关系或下载资格","重要，确认离职后仍可用为紧急","查看离职前后快照。仅删平台人员时保留待确认项，不自动删除其负责的组"],
  ["P12","多来源叠加","分别合规的授权组合后突破明确的职责分离要求，或一个来源允许删除而另一来源要求保护同一范围","重要","同屏列出来源及相交范围。无明确冲突规则时只做能力提示"],
  ["P13","执行结果不确定","写入超时、部分成功、回读不符、已进入执行暂停","紧急","按人员、组、策略、AK、桶侧保护逐项比对。确认结果后由原流程解除暂停"],
  ["P14","身份或数据未核实","云端 UID 不一致、清单截断、读取失败、策略正文缺失、程序账号无启用钥匙","待确认或采集事件","区分确实无启用钥与查询失败。保留已确认的问题，数据恢复后重查"],
  ["P15","高危定期复审","已获批长期高危能力到达复审日，建议每 90 天一次","预警，逾期重要","负责人确认必要性，记录复审人、期限及依据。未复审不能自动续批"],
  ["B01","新来源","同一身份或同一把 AK 首次在近 14 个完整覆盖日未出现的公网来源成功活动","预警。固定服务出现非登记来源为重要。基线不足显示学习中"],
  ["B02","突然切换","同一主体 10 分钟内从稳定来源切换到未登记来源，两端均有成功活动","重要。核对 VPN、代理、出差、故障切换及维护记录"],
  ["B03","多来源并发","同一把个人或固定服务 AK 在 5 分钟内出现至少 2 个独立来源组，每个至少 3 次成功请求，活动时间有交叠","重要。只有先后切换时归 B02。多机交付只对范围外并发或超过批准上限告警"],
  ["B04","登录失败激增","同一账号 10 分钟内至少 5 次认证失败，或同一来源对至少 5 个不同账号失败","重要。公共出口先核对代理和故障，区分验密失败与云端无权"],
  ["B05","失败后成功","满足 B04 后 15 分钟内，关联主体从异常来源成功登录或使用","重要。随后读取密钥或执行高危变更时升级紧急"],
  ["B06","非约定时间使用","明确限定运行窗口的身份在窗口外成功调用，排除已批准延期","重要。无明确窗口时仅做行为提示，不能把夜间工作一律判违规"],
  ["B07","旧钥或离职身份活动","停用、重签、离职生效之后仍有对应身份请求","失败请求提示旧服务未切换。新成功请求经身份和时间复核后为紧急"],
  ["B08","角色来源异常","角色会话来自未登记的调用方、任务或环境，或出现与平台回执无法关联的风险操作","重要。确认控制身份执行未批准高危写入为紧急，无法映射时不点名个人"],
  ["B09","批量接触凭据","10 分钟内同一工作台用户成功获取至少 3 把不同凭据，或重复获取同一把至少 5 次","重要。列出操作人、对象、复验及服务端发出结果，核实发布单"],
  ["B10","接触后异常使用","同一把 AK 文件发出后 30 分钟内发生新来源成功调用","重要。叠加异常公网下载或高危写入升紧急。严禁据此直接认定下载人实施操作"],
  ["B11","权限或凭据管理","新建 AK、恢复登录能力、修改信任策略、授予管理权限、扩大组成员范围","与批准变更及回执匹配则留痕。缺少关联先核实，确认未批准的高危操作为紧急"],
  ["B12","监控被修改","审计投递被停、日志范围缩小、关键规则被停用、通知接收人被移除","重要。明确无批准且造成关键监控失效为紧急，通知独立复核人"],
  ["B13","越界尝试","同一主体 5 分钟内针对非批准范围累计至少 20 次拒绝，涉及至少 3 个资源","重要。单个客户端预览附带请求失败不判定数据泄露，展开错误码与请求 ID"],
  ["B14","越界成功","操作、资源、时间、主体均已核实，且确认无其他有效业务授权覆盖","紧急。列明实际成功动作和依据，审批数据不完整时降为待核实的重要事件"],
  ["B15","账号流出突增","15 分钟公网流出超过本环境配置的下限且达到同期中位数 3 倍。内网独立设阈值","重要，先通知 CTO。未配置绝对值不启用，禁止自动归因给某把钥"],
  ["B16","单钥公网下载异常","个人 AK 示例为 15 分钟超过 10 GB 且达到基线 3 倍，或独立固定红线 50 GB。项目和交付另配","重要。新来源且超固定红线，或证实越界，升紧急"],
  ["B17","异常访问范围","首次成功访问敏感桶、跨项目目录、超出客户约定范围或首次从公网读取内网专用数据","有权限但偏离用途为重要。与明确业务禁令冲突且证据完整为紧急"],
  ["B18","批量删除或破坏","建议 5 分钟内成功删除至少 100 个对象，或出现敏感目录的非计划删除","重要，确认越界或异常来源叠加为紧急。批量 API 请求数不等于对象数，拿不到对象结果时只报请求异常"],
  ["B19","桶访问控制变化","新增公开读写、扩大跨账号授权、修改保护策略、影响已登记禁覆盖范围","重要。确认未批准公开敏感桶或关闭保护并发生写入为紧急"],
  ["B20","交付拉取异常","交付结束后仍有新成功读取、非约定机群外读、同批短时显著重复拉取","关联原单及重传说明。确认未授权成功访问为紧急。重传只表示额外流量"],
  ["B21","交付进度与授权脱节","Pipeline 明确失败、接近截止仍未完成、授权先到期、结束后资源未回收","期限预警，失败或中断为重要。回收残留归 P10，避免重复通知"],
  ["B22","ECS 或网络风险操作","短时新建实例超批准数量，异常释放、开放高风险入口、变更公网地址或共享带宽包","重要。未批准且影响生产的破坏性变更升紧急。核对实例、地域、网络边界和来源"],
  ["B23","成本或闲置资源","账单日费用达到同类有效日中位数 3 倍且超预算下限，或交付结束后关联实例仍运行","预警或重要。显示账单时间和归属依据，不自动停机"]
]

const samples = [
  {id:'A-114',rule:'P06',level:'重要',time:'10:41',title:'个人 AK 可删除全桶对象，未登记用途',target:'沈辰 · 个人 AK ••2K8R',owner:'沈辰',
   source:'个人直授 lab-storage-admin',expected:'仅上传到 incoming/。',actual:'oss:* 匹配 lab-archive 整桶对象，包含覆盖和删除。没有匹配到审批。',advice:'核对业务范围和其他有效授权，通过权限页按目录收敛。'},
  {id:'A-113',rule:'B04',level:'重要',time:'10:32',title:'控制台连续 6 次登录失败',target:'苏晴 · 个人 RAM',owner:'苏晴',
   source:'ActionTrail 登录记录',expected:'排除办公代理或过期口令。',actual:'10:23 至 10:32 发生 6 次认证失败，尚未发现成功登录。',ips:['203.0.113.80 · 未登记出口'],advice:'请本人确认登录，检查是否有后续成功活动。'},
  {id:'A-112',rule:'P03',level:'重要',time:'09:15',title:'平台已入组，云端缺少成员关系',target:'素材加工 · 个人 RAM',owner:'林安',
   source:'平台组名单与云组回读',expected:'加入素材加工 RAM 共享组。',actual:'审批已通过，云组回读未找到该成员。',advice:'核对身份 UID 和同类组，确认后再同步。'},
  {id:'A-111',rule:'P08',level:'预警',time:'08:30',title:'项目 AK 连续 46 天无使用记录',target:'素材归档 · 项目 AK ••9W4T',owner:'陈远',
   source:'AK 使用记录及日志覆盖检查',expected:'近 30 天应有归档任务。',actual:'演练日志覆盖完整，上次成功调用在 46 天前。',advice:'核实定时任务与备用场景，确认依赖后制定回收计划。'},
  {id:'A-110',rule:'R01',level:'预警',time:'08:02',title:'流量规则缺少独立通知接收人',target:'B15 · 账号流出突增',owner:'CTO',
   source:'演练规则配置',expected:'告警升级需有备用处理人。',actual:'当前仅指定主处理人。',advice:'确认值班安排并核对接收范围。'},
  {id:'A-109',rule:'S01',level:'重要',time:'07:55',title:'演练日志源连续 3 次采集延迟',target:'OSS 访问日志 · 演练库',owner:'CTO',
   source:'演练采集任务',expected:'最近一次查询完整返回。',actual:'07:40 至 07:55 的数据尚不完整。',advice:'查看日志投递与查询权限，补齐缺口后再确认结果。'},
  {id:'A-108',rule:'B16',level:'紧急',time:'10:27',title:'新来源下载 68 GB，超过项目红线',target:'视频打包 · 项目 AK ••7Q2M',owner:'林安',
   source:'OSS 访问日志 · 凭据接触记录 · B10',expected:'登记出口 192.0.2.18，未批准其他出口。',actual:'10:00 林安验密领取密钥文件。10:12 新来源开始读取，至 10:27 公网下载 68 GB，涉及 2 个目录。',ips:['198.51.100.26 · 新来源 · 68 GB','192.0.2.18 · 登记出口 · 同期无请求'],
   advice:'先确认代理、临时链接和打包任务。文件领取人不一定是调用人。若需换钥，复核旧钥状态、业务切换和后续请求。'},
  {id:'A-107',rule:'P05',level:'紧急',time:'10:18',title:'共享策略新增未批准的整桶删除',target:'标注质检 · 共享 AK 组',owner:'苏晴',
   source:'组策略回读 v8 · 批准版本 v7',expected:'仅允许列举与下载 review/ 目录。',actual:'新增 oss:DeleteObject，覆盖 lab-media 整桶。影响 12 个身份，涉及 9 名成员。',advice:'核对审批记录及变更人。在权限管理中恢复批准版本后，再核对全部成员授权。'},
  {id:'A-106',rule:'B03',level:'重要',time:'10:05',title:'个人 AK 在 3 个出口同时使用',target:'周岚 · 个人 AK ••6D9K',owner:'周岚',
   source:'操作审计 · 10:00 至 10:05',expected:'仅登记办公出口，未配置多机任务。',actual:'3 个独立来源同时成功调用，每个来源均超过 3 次。',ips:['192.0.2.18 · 办公出口 · 16 次','203.0.113.40 · 未登记 · 12 次','198.51.100.6 · 未登记 · 7 次'],advice:'请本人核对 VPN、代理和临时任务，排除出口切换。'},
  {id:'A-105',rule:'P01',level:'重要',time:'09:53',title:'个人账号绕过组继承直接获得写权限',target:'陈远 · 个人 RAM',owner:'陈远',handler:'苏晴',
   source:'个人直授 · lab-editor',expected:'通过标注质检组继承只读权限。',actual:'个人策略额外允许向 lab-media/review/ 写入。',advice:'核实写入用途及组权限覆盖范围。清理直授后再次核对防护规则。'},
  {id:'A-104',rule:'B09',level:'重要',time:'09:41',title:'短时间内领取 4 把不同凭据',target:'林安 · 工作台',owner:'林安',handler:'CTO',
   source:'工作台下载审计',expected:'本次发布记录仅涉及 1 把项目 AK。',actual:'09:31 至 09:41 完成 4 次复验，服务端已发出 4 份不同的凭据。',advice:'核对发布清单、操作人和使用设备。服务端发出不代表文件已被保存。'},
  {id:'A-103',rule:'P02',level:'重要',time:'09:22',title:'控制台账号同时持有启用中的 AK',target:'周岚 · 个人 RAM',owner:'周岚',handler:'林安',status:'待复核',
   source:'RAM 用户清单 · 凭据核对',expected:'控制台和程序调用使用独立身份。',actual:'首次核对发现 1 把启用中的 AK。',note:'已迁移程序并停用旧钥，09:45 回读显示旧钥已停用。',advice:'复核新程序身份和原账号下的密钥状态。'},
  {id:'A-102',rule:'P09',level:'预警',time:'09:00',title:'交付授权将在 24 小时内到期',target:'样本交付 · 项目 AK ••8T3P',owner:'苏晴',
   source:'交付申请 · LAB-26',expected:'明日 08:00 到期。',actual:'仍有 2 个批次未完成打包。',advice:'确认是否需要延期，保留已有批次进度。'},
  {id:'A-101',rule:'B02',level:'重要',time:'08:46',title:'服务出口切换至未登记来源',target:'标注质检 · 项目 AK ••1K6V',owner:'苏晴',handler:'林安',status:'已关闭',
   source:'操作审计',expected:'仅通过登记出口访问。',actual:'08:42 至 08:46 出口切换，无并发区间。',ips:['192.0.2.18 · 原出口','203.0.113.12 · 备用出口'],note:'已核对故障切换工单，复核通过。',advice:'核实备用出口是否已纳入登记。'}
]
const limits={
  B16:{label:'项目单钥 15 分钟公网下载红线（GB）',min:1,initial:50,value:68,unit:'GB',strict:true},
  B03:{label:'5 分钟内独立并发来源数',min:2,initial:2,value:3,unit:'个'},
  B09:{label:'10 分钟内不同凭据数',min:1,initial:3,value:4,unit:'把'}
}
const tabs=['总览','权限管理','行为监控','规则与通知','采集状态']
const levels=['紧急','重要','预警']
const assignees=['CTO','林安','苏晴']
const esc=v=>escapeHtml(v)
const options=(values,current)=>values.map(v=>`<option${v===current?' selected':''}>${esc(v)}</option>`).join('')
const lookup=id=>rules.find(r=>r[0]===id)||[id,id==='R01'?'通知配置':'采集延迟','演练运维通知，不参与 38 条云风险规则的统计。']
const tag=level=>`<span class="ac-level" data-level="${level}">${level}</span>`
let demo,tab=0
const thresholds={}
const events=samples.map(s=>({status:s.handler?'处理中':'待认领',...s,log:[s.time+' · 触发 '+s.rule,...(s.handler?['分派给 '+s.handler]:[]),...(s.note?[s.note]:[])]}))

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
  if(demo){
    draw({status:{},gaps:[],rows:[
      {name:'运维入口',id:'sg-demo-01',region:'华东 1',source:'0.0.0.0/0',protocol:'TCP',ports:'22/22',red:true},
      {name:'对外网站',id:'sg-demo-02',region:'华北 2',source:'::/0',protocol:'TCP',ports:'443/443',red:false}
    ]})
    return
  }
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
  const entries=[]
  if(demo&&p.accounts.length)entries.push([p.accounts[0],p.root?'对象存储读取、上传 · 含条件限制':'对象存储列举、读取 · 组授权 2 条'])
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
  app.querySelector(':scope > .warning')?.remove()
  const root=document.createElement('div')
  root.className='ac-center'
  header.after(root)
  if(demo===undefined)demo=!state.connected
  header.insertAdjacentHTML('beforeend','<div class="ac-modes" aria-label="数据来源"><button type="button">测试实况</button><button type="button">演练案例</button></div>')
  const modes=header.querySelectorAll('.ac-modes button')
  modes.forEach((b,i)=>b.onclick=()=>{demo=!!i;tab=0;draw()})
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
    header.querySelector('p').textContent=demo?'演练数据，刷新后重置。不会修改云权限或发送消息。':tab===2?'仅统计工作台可见的交付与云执行记录，尚未接入全量云审计。':'每小时核对测试账号。'
    const available=demo?[...tabs.keys(),5]:[0,5,2]
    root.innerHTML=`<div class="ac-tabs" aria-label="告警分类">${available.map(i=>`<button type="button" ${i===5?'data-security-tab':''} aria-pressed="${tab===i}">${i===5?'安全组'+(!demo&&state.securityGroups?.count?' '+state.securityGroups.count:''):!demo&&!i?'账号核对':tabs[i]}</button>`).join('')}</div><div class="ac-content"></div>`
    root.querySelectorAll('.ac-tabs button').forEach((b,i)=>b.onclick=()=>{tab=available[i];draw();root.querySelectorAll('.ac-tabs button')[i].focus({preventScroll:true})})
    const content=root.lastElementChild
    if(tab===5){
      if(!demo)header.querySelector('p').textContent='每小时检查各地域安全组，仅在工作台提醒。'
      securityPanel(content)
    }else if(demo)inbox(content)
    else if(tab===2)peoplePanel(content,livePeople())
  }
  draw()
}

const moduleOf=e=>e.rule==='P08'?2:({P:1,B:2,R:3,S:4})[e.rule[0]]
const sections=[
  {},
  {'管理规则不符':'P01 P02 P07 P11','信息不同步':'P03 P04 P05 P13 P14','权限过大':'P06 P12 P15','授权期限':'P09 P10'},
  {'异常登录':'B04 B05','来源与并发':'B01 B02 B03 B08','异常流量':'B15 B16 B20','异常操作':'B06 B07 B09 B10 B11 B12 B13 B14 B17 B18 B19 B21 B22 B23','长期未使用':'P08'},
  {'通知配置':'R01'},{'采集延迟':'S01'}
]
function sectionOf(e){
  if(!tab)return tabs[moduleOf(e)]
  return Object.keys(sections[tab]).find(label=>sections[tab][label].split(' ').includes(e.rule))
}
const panel=(title,note,body)=>`<section class="panel ac-block"><h2>${title}</h2><p>${note}</p>${body}</section>`
function distribution(labels,items,segment,ring=false){
  const counts=labels.map(l=>items.filter(e=>sectionOf(e)===l).length)
  const total=items.length,max=Math.max(...counts,1)
  let offset=0
  const arcs=counts.map((n,i)=>{
    const size=100*n/(total||1)
    const arc=`<circle cx="50" cy="50" r="42" pathLength="100" fill="none" stroke-width="12" stroke="var(--ac-c${i})" stroke-dasharray="${size} ${100-size}" stroke-dashoffset="${-offset}" />`
    offset+=size
    return arc
  }).join('')
  const rows=labels.map((l,i)=>`<button type="button" data-segment="${l}" aria-pressed="${segment===l}" style="--series:var(--ac-c${i})">
    <span>${l}</span>${ring?'':`<span class="ac-track"><i style="width:${counts[i]/max*100}%"></i></span>`}<strong>${counts[i]}</strong></button>`).join('')
  return `<div class="ac-dist${ring?' ac-ring':''}">${ring?`<div class="ac-pie" aria-hidden="true"><svg viewBox="0 0 100 100">${arcs}</svg><strong>${total}</strong><small>未关闭</small></div>`:''}<div>${rows}</div></div>`
}
function timeline(items){
  const hours=[6,7,8,9,10]
  const counts=hours.map(h=>items.filter(e=>Number(e.time.slice(0,2))===h).length)
  return `<div class="ac-columns">${hours.map((h,i)=>`<div><strong>${counts[i]}</strong><i style="height:${counts[i]*65/Math.max(...counts,1)}%"></i><small>${String(h).padStart(2,'0')}:00</small></div>`).join('')}</div>`
}
function traffic(){
  const values=[3,5,4,8,9,7,12,26,68]
  const points=values.map((v,i)=>`${30+i*44},${145-v*1.7}`)
  const lines=[0,25,50,75].map(n=>`<path d="M30 ${145-n*1.7}h352" stroke="currentColor" opacity=".22"/><text x="0" y="${149-n*1.7}">${n}</text>`).join('')
  return `<svg class="ac-trend" viewBox="0 0 409 177" role="img" aria-label="项目 AK 尾号 7Q2M，每十五分钟公网下载量，单位 GB，依次为 ${values.join('、')}">
    ${lines}<path d="M30 60h352" stroke="var(--warn)" stroke-dasharray="5 4"/>
    <text x="36" y="53" style="fill:var(--warn)">红线 50</text>
    <polygon points="30,145 ${points.join(' ')} 382,145" fill="var(--blue)" opacity=".09"/>
    <polyline points="${points.join(' ')}" stroke="var(--blue)" stroke-width="3" fill="none" stroke-linejoin="round"/>
    ${values.map((v,i)=>`<circle cx="${30+i*44}" cy="${145-v*1.7}" r="4" fill="var(--blue)"><title>${v} GB</title></circle>`).join('')}
    <text x="348" y="22" style="fill:var(--blue)">68 GB</text>
    ${['08:27','08:57','09:27','09:57','10:27'].map((t,i)=>`<text x="${30+i*88}" y="169" text-anchor="middle">${t}</text>`).join('')}</svg>`
}
const grants=[
  ['苏晴','标注质检组（12 个身份）','组继承 / v8','oss:DeleteObject','lab-media/*'],
  ['沈辰','个人 AK ••2K8R','直授 / lab-storage-admin','oss:*','lab-archive/*'],
  ['陈远','个人 RAM','直授 / lab-editor','oss:PutObject','lab-media/review/*'],
  ['林安','视频打包项目 AK ••7Q2M','项目专用 / lab-pack','oss:PutObject','lab-media/pack/*']
]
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
const profiles=[
  ['7Q2M','视频打包','10:27','OSS、ECS','2 个来源','新增来源，公网下载超过红线','A-108'],
  ['6D9K','周岚','10:05','OSS','3 个来源','并发出口待确认','A-106'],
  ['9W4T','素材归档','46 天前','OSS','近 30 天无记录','长期未使用','A-111']
]
function keyPanel(){
  return `<section class="panel ac-block ac-wide"><h2>AccessKey 深度分析</h2><p>演练快照，拟每日汇总。尚未开启定时采集。</p>${profiles.map(([key,owner,last,services,ips,note,id])=>
    `<button type="button" class="ac-ak" data-inspect="${id}"><strong>${owner}　••${key}</strong><span>最近使用 ${last}</span><span>${services}</span><span>${ips}</span><span>${note} ›</span></button>`).join('')}</section>`
}
function dashboard(charts,items,open,segment,pick){
  const groups=tab?Object.keys(sections[tab]):tabs.slice(1)
  const bars=panel(tab===1?'权限风险分类':'行为异常分类','当前未关闭通知，点击分类筛选',distribution(groups,open,segment))
  if(!tab)charts.innerHTML=panel('通知分布','按模块查看未关闭通知',distribution(groups,open,segment,true))+panel('新增通知','演练日 06:00 至 10:45，每小时新增条数',timeline(items))
  if(tab===1){
    charts.innerHTML='<section class="panel ac-block ac-wide"></section>'+bars+panel('受影响范围','按事件查看授权来源和影响对象',open.map(e=>`<button type="button" class="ac-owner" data-inspect="${e.id}"><span>${e.target}</span><strong>${e.owner} ›</strong></button>`).join('')||'<p>无未关闭通知</p>')
    riskStrip(charts.firstElementChild,grants,false)
  }
  if(tab===2)charts.innerHTML=bars+panel('公网下载趋势','视频打包 AK ••7Q2M，每 15 分钟下载量（GB）',traffic())+keyPanel()
  if(tab===3){
    const kinds=['权限规则','行为规则','支持试算']
    charts.innerHTML=panel('规则覆盖','点击分类查看规则清单',kinds.map((k,i)=>`<button type="button" class="ac-owner" data-kind="${i+1}">${k}<strong>${i===2?Object.keys(limits).length:rules.filter(r=>r[0][0]==='PB'[i]).length} 条 ›</strong></button>`).join(''))+
      panel('通知方式','仅预览，不向飞书发送消息',['紧急　立即提醒，15 分钟未认领升级','重要　首次提醒，4 小时未认领催办','预警　每日汇总，临期单独提醒'].map(t=>`<p class="ac-policy">${t}</p>`).join(''))
  }
  if(tab===4)charts.innerHTML=''
  charts.querySelectorAll('[data-segment]').forEach(b=>b.onclick=()=>pick(b.dataset.segment))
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
function samplePeople(){
  const day=Date.parse(beijingDate()+'T00:00:00+08:00')
  return [
    ['苏晴','个人 RAM','10:32','控制台登录失败',[2,3,4,2,1,4,6],[0,0,0,0,0,0,6],['A-113','A-101']],
    ['周岚','个人 AK ••6D9K','10:05','个人 AK 多来源并发',[18,22,19,26,17,24,36],[0,0,0,0,0,0,19],['A-106']],
    ['林安','工作台账号','09:41','领取凭据',[5,4,7,3,6,5,4],[0,0,0,0,0,0,4],['A-104','A-108']],
    ['沈辰','个人 AK ••2K8R','09:28','列举文件',[6,9,4,8,4,6,3],[],[]],
    ['陈远','个人 RAM','08:30','控制台登录',[4,4,2,5,3,4,1],[],['A-111']],
    ['叶宁','','','',[],[],[]]
  ].map(([name,account,time,label,total,flagged,ids])=>{
    const [hours,minutes]=time.split(':').map(Number)
    return {name,login:'',accounts:account?[account]:[],alerts:events.filter(e=>ids.includes(e.id)),total,flagged,
      internet:name==='周岚'?[1,3,2,6,4,3,9]:name==='沈辰'?[3,5,1,4,2,3,1]:[],
      internal:name==='周岚'?[8,6,9,7,5,11,8]:name==='沈辰'?[6,2,4,5,3,7,4]:[],
      records:time?[{label,at:day+(60*hours+minutes)*60000}]:[]}
  })
}
function monitoredProjects(){
  if(demo)return [
    ['视频打包','A-108','7Q2M',[30,46,38,55,45,65,76],[5,7,4,8,12,9,68],[22,26,19,25,20,41,33]],
    ['素材归档','A-111','9W4T',[0,0,0,0,0,0,0],[],[]],
    ['标注质检','A-101','1K6V',[14,16,11,17,24,21,19],[2,4,3,6,5,2,4],[9,12,15,10,12,20,18]]
  ].map(([name,id,mask,total,internet,internal],i)=>{
    const notice=events.find(e=>e.id===id)
    return {root:i+1,name,accounts:['项目 AK ••'+mask],login:'',total,flagged:i===1?[]:[0,0,0,0,0,0,1],alerts:[notice],internet,internal,records:
      i===1?[]:[{label:notice.title,at:Date.parse(beijingDate()+'T'+notice.time+':00+08:00')}]}
  })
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
  dialog.querySelectorAll('[data-notice]').forEach(b=>b.onclick=()=>detail(p.alerts.find(e=>e.id===b.dataset.notice),refresh))
  const link=dialog.querySelector('[data-accounts]')
  if(link)link.onclick=()=>{
    closeDialog()
    state.person=p.person
    state.query=''
    state.accessTab='people'
    setDemoRoute('access')
  }
}
function inbox(container){
  const items=events.filter(e=>!tab||moduleOf(e)===tab)
  let filter='',status='未关闭',query='',segment=''
  container.innerHTML=`<div class="ac-stats panel" ${tab?'hidden':''}></div><div class="ac-charts"></div><div class="ac-extra"></div><section class="panel ac-list">
    <div class="head"><h2>${tab?tabs[tab]+'通知':'全部通知'}</h2><small role="status"></small></div>
    <div class="ac-tools"><input aria-label="搜索事件" type="search" placeholder="搜索人员、项目、AK、IP 或编号">
    <select aria-label="处理状态">${options(['未关闭','待认领','处理中','待复核','已关闭','全部状态'])}</select>
    <button type="button" class="secondary">重置筛选</button></div>
    <div class="ac-line ac-titles"><span>级别</span><span>事件与影响对象</span><span>处理人</span><span>状态</span><span>时间</span></div>
    <div class="ac-results" aria-live="polite"></div></section>`
  const [stats,charts,extra,list]=container.children
  let refreshPeople
  if(tab===2){
    const host=document.createElement('div'),more=document.createElement('details')
    more.className='panel ac-directory ac-all'
    more.innerHTML='<summary>全部行为指标与项目 AK</summary>'
    charts.before(host,more)
    more.append(charts)
    refreshPeople=peoplePanel(host,samplePeople())
  }
  const [search,select,clear]=list.querySelector('.ac-tools').children
  if(tab===3){
    extra.innerHTML='<details class="panel ac-directory"><summary>查看全部规则（38）</summary><div></div></details>'
    catalog(extra.querySelector('div'))
  }
  if(tab===4)sources(extra)
  search.oninput=()=>{query=search.value.trim().toLowerCase();updateList()}
  select.onchange=()=>{status=select.value;updateList()}
  clear.onclick=()=>{segment=filter=query=search.value='';status=select.value='未关闭';update();search.focus()}
  const match=(e,f)=>f==='待复核'?e.status===f:e.level===f
  function update(){
    refreshPeople?.()
    const open=items.filter(e=>e.status!=='已关闭')
    dashboard(charts,items,open,segment,label=>{
      segment=segment===label?'':label
      query=search.value=filter=''
      status=select.value='未关闭'
      update()
      search.focus({preventScroll:true})
      list.scrollIntoView({block:'start'})
    })
    charts.querySelectorAll('[data-inspect]').forEach(b=>b.onclick=()=>detail(items.find(e=>e.id===b.dataset.inspect),update))
    charts.querySelectorAll('[data-kind]').forEach(b=>b.onclick=()=>{
      extra.querySelector('details').open=true
      extra.querySelector('input').value=''
      const category=extra.querySelector('select')
      category.selectedIndex=Number(b.dataset.kind)
      category.onchange()
      category.focus()
    })
    stats.innerHTML=[...levels,'待复核'].map(label=>`<button type="button" data-level="${label}" aria-pressed="${filter===label}"><span>${label==='待复核'?label:label+'未关闭'}</span><strong>${open.filter(e=>match(e,label)).length}</strong></button>`).join('')
    for(const b of stats.children)b.onclick=()=>{
      filter=filter===b.dataset.level?'':b.dataset.level
      segment=''
      status=select.value='未关闭'
      update()
      stats.querySelector(`[data-level="${b.dataset.level}"]`).focus({preventScroll:true})
    }
    updateList()
  }
  function updateList(){
    const shown=items.filter(e=>(!segment||sectionOf(e)===segment)&&(!filter||match(e,filter))&&(status==='全部状态'||(status==='未关闭'?e.status!=='已关闭':e.status===status))&&
      [e.id,e.rule,e.title,e.target,e.owner,e.handler,e.source,...(e.ips||[])].join(' ').toLowerCase().includes(query))
    list.querySelector('small').textContent=[segment,filter,shown.length+' 条'].filter(Boolean).join(' / ')
    shown.sort((a,b)=>levels.indexOf(a.level)-levels.indexOf(b.level)||b.time.localeCompare(a.time))
    list.lastElementChild.innerHTML=shown.map(e=>`<button type="button" class="ac-line" data-case="${e.id}" aria-haspopup="dialog">
      ${tag(e.level)}<span class="ac-description"><strong>${e.title}</strong><small>${e.rule} · ${e.target}</small></span>
      <span class="ac-person">${e.handler||'未分派'}</span><span>${e.status}</span><time>${e.time}</time><span aria-hidden="true">›</span></button>`).join('')||
      '<p class="ac-empty">没有匹配的事件，试试重置筛选。</p>'
    list.querySelectorAll('[data-case]').forEach(b=>b.onclick=()=>detail(items.find(e=>e.id===b.dataset.case),update))
  }
  update()
}
function detail(e,refresh){
  const open=e.status!=='已关闭',review=e.status==='待复核',initial=e.status==='待认领'
  const [id,name,trigger]=lookup(e.rule)
  const limit=limits[id]
  const actions=review?['复核通过','退回处理']:initial?['认领','分派']:open?['提交复核','转交']:['重新打开']
  const receiver=e.level==='预警'||e.owner==='CTO'?e.owner:`CTO、${e.owner}`
  openDialog('演练事件 · '+e.id,`<div class="ac-detail">
    <div><div class="ac-meta">${tag(e.level)} ${e.status} · ${e.handler||'未分派'}</div><h3>${e.title}</h3><p>${e.target} · 归属 ${e.owner}</p></div>
    <div class="ac-evidence"><strong>核对依据</strong><p>${e.source}</p>
      <strong>预期范围</strong><p>${e.expected}</p><strong>实际发现</strong><p>${e.actual}</p>
      ${e.ips?`<details><summary>来源 IP（${e.ips.length}）</summary>${e.ips.map(ip=>`<p>${ip}</p>`).join('')}</details>`:''}
    </div>
    <div><strong>建议处理</strong><p>${e.advice}</p></div>
    <details><summary>${id} · ${name}</summary><p>${trigger}</p>${limit?`<p>触发时演练阈值 ${limit.initial} ${limit.unit}</p>`:''}</details>
    <details><summary>通知预览 · ${receiver}</summary><p>${e.level==='预警'?'每日汇总':'站内与飞书'} · 仅演练，未发送</p><p>【测试】${e.level} · ${e.id} · ${name} · ${e.status}。请登录工作台查看。</p></details>
    <details open><summary>处理记录（${e.log.length}）</summary>${e.log.map(line=>`<p>${esc(line)}</p>`).join('')}</details>
    <div class="ac-handle">
      ${open&&!review?`<label>分派或转交给<select>${options(assignees.filter(a=>a!==e.handler))}</select></label>`:''}
      <label>${initial?'备注（可选）':review?'复核意见':'处理说明'}<textarea rows="2" maxlength="300" placeholder="仅用于演练，请勿填写敏感信息"></textarea></label>
      <div role="alert"></div><div class="ac-actions">${actions.map((a,i)=>`<button type="button" class="${i?'secondary':'primary'}">${a}</button>`).join('')}</div>
    </div></div>`)
  const box=dialog.querySelector('.ac-handle')
  box.querySelectorAll('button').forEach(b=>b.onclick=()=>{
    const action=b.textContent,note=box.querySelector('textarea').value.trim()
    if(!initial&&!note){
      box.querySelector('[role=alert]').textContent=review?'请填写复核意见':'请填写处理说明'
      return box.querySelector('textarea').focus()
    }
    if(action==='认领')e.handler='CTO'
    if(action==='转交'||action==='分派')e.handler=box.querySelector('select').value
    e.status=action==='复核通过'?'已关闭':action==='提交复核'?'待复核':'处理中'
    e.log.push(`${action} · ${e.handler}${note?' · '+note:''}`)
    closeDialog()
    refresh()
    notify('演练事件已更新 · '+e.status)
  })
}
function catalog(container){
  container.innerHTML=`<section class="panel"><div class="ac-tools"><input type="search" aria-label="搜索规则" placeholder="搜索规则编号或关键词">
  <select aria-label="规则类型">${options(['全部规则','权限管理','行为监控','可试算'])}</select><small role="status"></small></div>
  <p class="muted">仅预览规则。B03、B09、B16 可调整阈值并试算，历史事件保持原判定。</p><div></div></section>`
  const card=container.firstElementChild
  const [search,select,count]=card.firstElementChild.children
  function update(){
    const group=select.selectedIndex
    const term=search.value.trim().toLowerCase()
    const shown=rules.filter(r=>(group===3?limits[r[0]]:!group||r[0].startsWith(group===1?'P':'B'))&&r.join(' ').toLowerCase().includes(term))
    count.textContent=shown.length+' 条规则'
    card.lastElementChild.innerHTML=shown.map(([id,name,trigger])=>`<button class="ac-rule" type="button" data-rule="${id}"><span>${id}</span><span class="ac-description"><strong>${name}</strong><small>${trigger}</small></span><span>${limits[id]?'试算':'详情'} ›</span></button>`).join('')||'<p class="ac-empty">未找到规则</p>'
    card.querySelectorAll('[data-rule]').forEach(b=>b.onclick=()=>ruleDetail(lookup(b.dataset.rule)))
  }
  search.oninput=select.onchange=update
  update()
}
function ruleDetail([id,name,trigger,level,action]){
  const l=limits[id]
  openDialog(`${id} · ${name}`,`<div class="ac-detail">
    <div><strong>触发条件</strong><p>${trigger}</p></div>
    <div><strong>等级与处理</strong><p>${level}</p>${action?`<p>${action}</p>`:''}</div>
    ${l?`<div class="ac-evidence"><label>${l.label}<input type="number" min="${l.min}" max="100000" step="1" value="${thresholds[id]??l.initial}"></label>
    <p role="status"></p><div class="ac-actions"><button type="button" class="primary">应用到演练</button><button type="button" class="secondary">恢复默认</button></div></div>`:''}
    <div><strong>通知方案</strong><p>紧急和重要事件提醒 CTO 与对应负责人，预警按日汇总。无法确定归属时由 CTO 核查。</p><p>仅预览，不投递消息。</p></div></div>`)
  if(!l)return
  const box=dialog.querySelector('.ac-evidence'),input=box.querySelector('input'),[apply,restore]=box.querySelectorAll('button')
  input.oninput=()=>{
    const n=input.valueAsNumber
    apply.disabled=!Number.isInteger(n)||!input.validity.valid
    const hit=l.strict?l.value>n:l.value>=n
    box.querySelector('p').textContent=apply.disabled?`请输入 ${l.min} 至 100000 的整数`:`样例 ${l.value} ${l.unit}，${hit?'命中':'未命中'}此阈值。仅试算这一条件。`
  }
  input.oninput()
  restore.onclick=()=>{input.value=l.initial;input.oninput()}
  apply.onclick=()=>{thresholds[id]=input.valueAsNumber;closeDialog();notify('已保存本页试算值，刷新后重置')}
}
function sources(container){
  const rows=[
    ['身份','RAM 账号及权限',state.connected?'已连接':'未连接','切换到测试实况查看最近一次核对结果。'],
    ['身份','ActionTrail 操作审计','未接入规则','登录、云资源操作和来源 IP。'],
    ['身份','AccessKey 审计','未定时采集','拟每日汇总访问服务、操作、来源及资源。'],
    ['流量','OSS 访问日志','未接入规则','按密钥核对请求、读写目录和流量。'],
    ['流量','云监控','仅安全概览','账号流出量不用于推算单把密钥的下载量。'],
    ['业务','工作台操作记录','未接入规则','密钥接触、权限变更和复验结果。'],
    ['业务','Pipeline 批次','未接入规则','交付进度、授权期限及资源回收。'],
    ['业务','飞书安全通知','仅预览','本页不发送消息，不影响已有审批通知。']
  ]
  container.innerHTML='<div class="ac-feeds">'+['身份','流量','业务'].map(kind=>panel(kind+'数据源','测试环境接入范围',rows.filter(r=>r[0]===kind).map(([,title,status,note])=>`<div class="ac-source"><span class="ac-description"><strong>${title}</strong><small>${note}</small></span><span>${status}</span></div>`).join(''))).join('')+'</div>'
}
window.appleAlertCenter={available:()=>javaMode&&ramTest&&state.role==='cto'&&state.corporate===false&&location.port==='8443',mount}
})()
