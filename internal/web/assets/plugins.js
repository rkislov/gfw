'use strict';

const pluginsView=(()=>{
  let seq=0;
  const btn=(title,run)=>{
    const b=node('button',title,'ops-action');b.type='button';b.onclick=run;return b;
  };
  function open(m){
    if(m.kind==='traffic'){filterTraffic(m.options);location.hash='traffic';return;}
    const form=$('report-form');
    for(const [key,value] of Object.entries(m.options))form.elements.namedItem(key).value=value;
    location.hash='analytics';
  }
  async function change(method,m,previous){
    if(!confirm((method==='DELETE'?'Удалить':'Установить')+' «'+m.name+'» v'+m.version+'?'))return;
    const id=seq;
    try{
      await api('/plugins',{method,body:JSON.stringify({id:m.id,digest:m.digest,previous:previous?.digest||''})});
      if(seq===id)void page('plugins');
    }catch(e){if(id===seq)$('plugin-error').textContent=e.message;}
  }
  const headers=['Название','Тип','Версия','Назначение','Действия'];
  const row=(m,buttons)=>[m.name,m.kind==='report'?'Отчёт':'Фильтр',String(m.version),m.description,buttons];
  async function page(key){
    const id=++seq;
    if(key!=='plugins')return;
    $('plugin-error').textContent='';$('plugin-source').textContent='Загрузка…';
    $('plugin-list').replaceChildren();$('plugin-installed').replaceChildren();
    try{
      const data=await api('/plugins');
      if(id!==seq)return;
      $('plugin-source').textContent=!data.external?'Встроенный каталог':data.error?'Зеркало недоступно':'Подпись проверена · действует до '+new Date(data.expires).toLocaleString('ru');
      $('plugin-error').textContent=data.error;
      policyTable('plugin-installed',headers,data.installed.map(m=>{
        const actions=node('div','','ops-tools');
        actions.append(btn('Открыть',()=>open(m)),btn('Удалить',()=>change('DELETE',m,m)));
        return row(m,actions);
      }),'Выберите плагин в каталоге');
      policyTable('plugin-list',headers,data.available.map(m=>{
        const prev=data.installed.find(p=>p.id===m.id);
        return row(m,prev&&prev.version>=m.version?'Установлен':btn(prev?'Обновить':'Установить',()=>change('PUT',m,prev)));
      }),'Нет доступных плагинов');
    }catch(e){if(id===seq)$('plugin-error').textContent=e.message;}
  }
  $('plugin-refresh').onclick=()=>page('plugins');
  return {page};
})();
