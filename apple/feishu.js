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
    if(!response.ok){
      if(data.message)throw Error(data.message)
      if(response.status===401||response.status===403)
        throw Error('工作台会话校验失败，请在同一浏览器打开登录页后重试。')
      const label={start:'发起授权',finish:'确认飞书身份',unbind:'解绑飞书',status:'查询飞书状态'}[path]
      throw Error(label+'失败（HTTP '+response.status+'），请稍后重试。')
    }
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
      if(reply.result==='needsBinding'&&reply.ticket){
        const form=password.form
        const proof=document.createElement('input')
        proof.type='hidden'
        proof.name='feishuBinding'
        proof.value=reply.ticket
        form.append(proof)
        document.querySelector('h1').textContent='绑定飞书'
        const environment=document.querySelector('main > small')
        environment.textContent=environment.textContent.split(' · ')[0]+' · 飞书身份已验证'
        document.querySelector('main > small:last-child').textContent='此飞书尚未绑定，请在 5 分钟内绑定本人账号。'
        password.textContent='绑定并登录'
        password.disabled=false
        button.textContent='返回登录页'
        button.disabled=false
        button.onclick=()=>location.replace('/apple/login.html')
        show('')
        form.elements.username.focus()
        return
      }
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
  if(!login&&!status.canBind&&!status.bound)return
  button.hidden=false
  if(!login&&status.bound){
    button.textContent='解绑飞书'
    button.disabled=false
    button.onclick=()=>{
      button.closest('details')?.removeAttribute('open')
      openDialog('解绑飞书','<form class="rule" id="feishu-unbind">'+
        '<p>解绑后将停止飞书登录和审批通知。当前登录保留，可重新绑定。</p>'+
        '<label>复验工作台密码<input type="password" required maxlength="128" autocomplete="current-password"></label>'+
        '<p class="form-result" data-conflict role="alert"></p>'+
        '<footer class="access-actions"><button type="submit" class="secondary decision-rejected-text">确认解绑</button>'+
        '<button type="button" class="secondary" data-action="close">取消</button></footer></form>')
      const form=document.querySelector('#feishu-unbind')
      const input=form.querySelector('input')
      const submit=form.querySelector('[type=submit]')
      input.focus()
      form.onsubmit=async event=>{
        event.preventDefault()
        event.stopPropagation()
        if(submit.disabled)return
        submit.disabled=true
        const proof=input.value
        input.value=''
        try{
          await api('unbind',{proof,binding:status.binding})
          if(form.isConnected)closeDialog()
          button.disabled=true
          button.textContent='绑定飞书'
          button.onclick=null
          appleFeishu(button)
          notify('飞书已解绑，当前登录保留','good')
        }catch(err){
          form.querySelector('[role=alert]').textContent=err instanceof TypeError?'连接失败，请刷新确认绑定状态。':err.message
          submit.disabled=false
          input.focus()
        }
      }
    }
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
  if(login)document.querySelector('main > small:last-child').textContent='首次使用飞书登录，可在验证后绑定已有工作台账号。'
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
