'use strict';

const readinessView=(()=>{
  let seq=0;
  async function page(key){
    const id=++seq;
    if(key!=='readiness')return;
    const save=$('ready-export'),note=$('ready-state');
    $('ready-steps').hidden=!isAdmin();
    const summary=$('ready-summary');
    summary.hidden=true;
    $('ready-issues').onchange=null;save.onclick=null;save.disabled=true;note.textContent='Проверка…';$('ready-checks').replaceChildren();
    try{
      const data=await api('/readiness');
      if(seq!==id)return;
      const issues=data.checks.filter(c=>c.state!=='ok').length;
      note.textContent='GFW '+data.version+' · '+new Date(data.at).toLocaleString('ru');
      const filter=$('ready-issues');
      const ok=data.checks.length-issues;
      summary.replaceChildren();
      for(const [text,n,problem] of [['Всего',data.checks.length,false],['В норме',ok,false],['Требуют внимания',issues,true]]){
        const cell=node('div','',problem&&n?'needs-action':'');
        cell.append(node('span',text),node('strong',String(n)));summary.append(cell);
      }
      summary.hidden=false;
      function component(c){
        const route=new Map([['archives','backups'],['policy','firewall'],['confirmed','firewall'],['plugins','plugins'],['admin-password','users'],['admin-tls','pki'],['network','network']]).get(c.id);
        if(!route||!isAdmin())return c.name;
        const link=node('a',c.name,'text-link');link.href='#'+route;return link;
      }
      const draw=()=>policyTable('ready-checks',['Компонент','Результат','Подробности'],[...data.checks].sort((a,b)=>Number(a.state==='ok')-Number(b.state==='ok')).filter(c=>!filter.checked||c.state!=='ok').map(c=>[component(c),
        c.state==='ok'?node('span','В норме','text-teal-700'):node('span',c.state==='error'?'Ошибка':'Нет подтверждения','text-red-700'),c.detail]),filter.checked?'Все проверки пройдены':'Нет данных');
      filter.onchange=draw;draw();
      save.disabled=false;
      save.onclick=()=>{
        const a=node('a','');a.href=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:'application/json'}));
        a.download='gfw-readiness.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
      };
    }catch(e){if(id===seq)note.textContent='Проверка не завершена. '+e.message;}
  }
  return {page};
})();
