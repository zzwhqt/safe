// Shared by the public Apple login page and the signed-in account menu.
async function appleFeishu(button,login=false){
  const note=document.querySelector('#message')
  const show=text=>{if(login)note.textContent=text;else notify(text,'bad')}
  async function api(path,body){
    const options={cache:'no-store'}
    if(body){
      const csrf=await fetch('/api/csrf',options)
      if(!csrf.ok)throw Error('登录会话已过期，请刷新页面。')
      const {token}=await csrf.json()
      if(!token)throw Error('登录校验未完成，请刷新页面。')
      options.method='POST'
      options.headers={'X-CSRF-TOKEN':token,'Content-Type':'application/json'}
      options.body=JSON.stringify(body)
    }
    const response=await fetch('/api/feishu/'+path,options)
    const data=await response.json().catch(()=>({}))
    if(!response.ok)throw Error(data.message||'飞书授权未完成，请重新发起。')
    return data
  }
  const params=new URLSearchParams(location.search)
  if(login&&(params.has('code')||params.has('error')||params.has('state'))){
    // Restore the same-origin session on this public page without relaxing SameSite=Strict.
    history.replaceState(null,'','/apple/login.html')
    const password=document.querySelector('form button')
    password.disabled=true
    show('正在核对飞书身份…')
    try{
      const reply=await api('finish',{state:params.get('state'),code:params.get('error')?null:params.get('code')})
      if(!['bound','login'].includes(reply.result))throw Error('请重新发起飞书授权。')
      location.replace(reply.result==='bound'?'/apple/?feishu=bound':'/apple/')
      return
    }catch(err){
      password.disabled=false
      document.querySelector('#feishu-return').hidden=false
      show(err instanceof TypeError?'无法连接工作台，请稍后重试。':err.message)
    }
  }
  const status=await api('status').catch(()=>({}))
  if(!login&&!status.canBind)return
  button.hidden=false
  if(!login&&status.bound){
    button.textContent='已绑定飞书'
    if(params.get('feishu')==='bound'){
      history.replaceState(null,'','/apple/'+location.hash)
      notify('飞书已绑定，下次可使用飞书登录','good')
    }
    return
  }
  if(!status.enabled){
    button.textContent=login?'飞书登录暂未启用':'绑定飞书（未启用）'
    return
  }
  if(login)document.querySelector('main > small:last-child').textContent='首次使用飞书登录，请先用账号密码登录，在个人菜单中绑定飞书。'
  button.disabled=false
  button.onclick=async()=>{
    button.disabled=true
    try{
      const result=await api('start',{action:login?'login':'bind'})
      const url=new URL(result.url)
      if(url.origin!=='https://accounts.feishu.cn'||url.pathname!=='/open-apis/authen/v1/authorize')
        throw Error('飞书授权地址无效。')
      location.assign(url.href)
    }catch(err){
      button.disabled=false
      show(err instanceof TypeError?'无法连接飞书登录服务，请稍后重试。':err.message)
    }
  }
}
