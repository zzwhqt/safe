if(location.port==='18780'){
 document.querySelector('h1').textContent='数据安全工作台';
 document.querySelector('small').textContent='测试环境 · 使用工作台账号登录';
}
document.querySelector('form').onsubmit=async e=>{
 e.preventDefault();
 const form=e.currentTarget,button=form.querySelector('button'),message=document.querySelector('#message');
 if(button.disabled)return;
 button.disabled=true;
 try{
  const csrf=await (await fetch('/api/csrf')).json();
  const data=new URLSearchParams(new FormData(form));
  form.elements.password.value='';
  const response=await fetch('/api/login',{method:'POST',headers:{'X-CSRF-TOKEN':csrf.token},body:data});
  if(response.status===204)location.replace('/');
  else message.textContent=response.status===429?'请稍后再试':'登录失败，请核对工作台账号和密码';
 }catch{message.textContent='无法连接工作台服务。'}
 finally{button.disabled=false}
};
