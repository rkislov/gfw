'use strict';
const form=document.querySelector('#connect'), result=document.querySelector('#result');
async function connect(logout){
  const payload=logout?{logout}:Object.fromEntries(new FormData(form));
  form.reset();
  for(const b of form.querySelectorAll('button'))b.disabled=true;
  try{
    const response=await fetch('/connect',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
    const data=await response.json();
    result.textContent=response.ok?(logout?'Доступ завершён':data.ip+' · Доступ до '+new Date(data.lease.until).toLocaleTimeString('ru')):data.error;
  }catch{result.textContent='Портал недоступен. Проверьте подключение.'}
  finally{for(const b of form.querySelectorAll('button'))b.disabled=false;}
}
form.onsubmit=e=>{e.preventDefault();connect(false);};
document.querySelector('#exit').onclick=()=>connect(true);
