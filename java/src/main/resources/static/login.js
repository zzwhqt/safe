const changed=new URLSearchParams(location.search).get('changed')==='1';
if(changed){
 document.querySelector('small').textContent='工作台密码已更新，请使用新密码登录。';
 history.replaceState(null,'','/login.html');
}
if(['18780','8443'].includes(location.port)&&!changed){
 document.querySelector('h1').textContent='数据安全工作台';
 document.querySelector('small').textContent='测试环境 · 使用工作台账号登录';
}
document.querySelector('form').onsubmit=async e=>{
 e.preventDefault();
 const form=e.currentTarget,button=form.querySelector('button'),message=document.querySelector('#message');
 if(button.disabled)return;
 button.disabled=true;message.textContent='';
 try{
  const data=new URLSearchParams(new FormData(form));
  data.set('username',data.get('username').trim());
  const pasted=data.get('password').trim();
  if(/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i.test(pasted))data.set('password',pasted);
  form.elements.password.value='';
  for(let attempt=0;attempt<2;attempt++){
   const init=await fetch('/api/csrf',{cache:'no-store'});
   if(!init.ok){message.textContent='登录会话初始化失败（'+init.status+'），请稍后刷新。';return}
   const csrf=await init.json();
   if(!csrf.token){message.textContent='缺少登录校验信息，请刷新页面。';return}
   const response=await fetch('/api/login',{method:'POST',headers:{'X-CSRF-TOKEN':csrf.token},body:data});
   if(response.status===204){location.replace('/');return}
   if(data.has('feishuBinding')&&[409,503].includes(response.status)){
    message.textContent=response.headers.get('Content-Type')?.startsWith('text/plain')
     ?await response.text():'未能完成绑定，请返回登录页重试。';
    form.replaceChildren(message);
    document.querySelector('main > small:last-child').textContent='';
    return;
   }
   if(response.status===403&&attempt===0)continue;
   message.textContent=({
    401:'账号或密码不正确，请使用工作台登录名，区分大小写。',
    403:'登录会话校验失败，请允许本站 Cookie 后刷新重试。',
    429:'登录尝试过于频繁，请等待 1 分钟后再试。'
   })[response.status]||'登录服务暂时不可用（'+response.status+'），请稍后重试。';
   return;
  }
 }catch{message.textContent='无法连接工作台服务。'}
 finally{button.disabled=false}
};
