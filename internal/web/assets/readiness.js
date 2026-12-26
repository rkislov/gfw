'use strict';

const readinessView=(()=>{
  let seq=0;
  async function page(key){
    const id=++seq;
    if(key!=='readiness')return;
    const save=$('ready-export'),note=$('ready-state');
    $('ready-steps').hidden=!isAdmin();
    $('ready-issues').onchange=null;save.onclick=null;save.disabled=true;note.textContent='Проверка…';$('ready-checks').replaceChildren();
    try{
      const data=await api('/readiness');
      if(seq!==id)return;
      const issues=data.checks.filter(c=>c.state!=='ok').length;
      note.textContent='GFW '+data.version+' · '+new Date(data.at).toLocaleString('ru')+' · Требуют внимания '+issues+' из '+data.checks.length;
      const filter=$('ready-issues');
      function component(c){
        const route=new Map([['archives','backups'],['policy','firewall'],['confirmed','firewall'],['plugins','plugins']]).get(c.id);
        if(!route||!isAdmin())return c.name;
        const link=node('a',c.name,'text-link');link.href='#'+route;return link;
      }
      const draw=()=>policyTable('ready-checks',['Компонент','Результат','Подробности'],data.checks.filter(c=>!filter.checked||c.state!=='ok').map(c=>[component(c),
        c.state==='ok'?node('span','В норме','text-teal-700'):node('span',c.state==='error'?'Ошибка':'Нет подтверждения','text-red-700'),c.detail]),filter.checked?'Все проверки пройдены':'Нет данных');
      filter.onchange=draw;draw();
      save.disabled=false;
      save.onclick=()=>{
        const a=node('a','');a.href=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:'application/json'}));
        a.download='gfw-readiness.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
      };
    }catch(e){if(id===seq)note.textContent=e.message;}
  }
  return {page};
})();
