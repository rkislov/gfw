'use strict';

const pluginsView=(()=>{
  let seq=0;
  const form=$('mirror-form'),fields=form.elements;
  fields.mode.onchange=()=>{$('mirror-custom').hidden=fields.mode.value!=='custom';};
  form.onsubmit=async e=>{
    e.preventDefault();
    $('mirror-result').textContent='Проверка…';
    try{
      const data=Object.fromEntries(new FormData(form));data.minutes=Number(data.minutes);
      await api('/plugins/source',{method:'PUT',body:JSON.stringify(data)});
      $('mirror-result').textContent='Сохранено';if(location.hash==='#plugins')void page('plugins');
    }catch(err){$('mirror-result').textContent=err.message;}
  };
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
  let serviceTimer;
  const services={nginx:'Nginx',haproxy:'HAProxy'};
  async function changeService(entry,release){
    const remove=!!entry.installed;
    const prompt=remove?
      'Остановить и удалить gfw-'+entry.id+'? Активные подключения этого плагина прервутся. Профиль и TLS останутся на диске.'+
      (entry.dependencies?.length?' Из установленных GFW зависимостей будут удалены только ненужные ('+entry.dependencies.join(', ')+').':' Ранее установленные пакеты ОС останутся.') :
      'Установить gfw-'+entry.id+' '+release+' и недостающие зависимости через APT?'+
      (entry.engine?' Уже установленный '+services[entry.id]+' сохранится.':'')+
      ' Если на диске остался подтверждённый профиль, он снова запустится.';
    if(!confirm(prompt))return;
    const id=++seq;
    clearTimeout(serviceTimer);
    $('service-plugins').replaceChildren();
    $('service-result').textContent='Запуск операции…';
    try{
      await api('/updates/plugins/'+(remove?'remove':'install'),{method:'POST',body:JSON.stringify({id:entry.id})});
      if(id===seq)void loadServices(id);
    }catch(e){if(id===seq)$('service-result').textContent=e.message;}
  }
  async function loadServices(id){
    clearTimeout(serviceTimer);
    const result=$('service-result');
    try{
      const data=await api('/updates/plugins');
      if(id!==seq)return;
      result.classList.toggle('text-red-700',data.task.failed);
      result.textContent=data.pending?'Дождитесь завершения обновления GFW.':data.task.message;
      if(data.task.running||data.pending){
        $('service-plugins').replaceChildren();
        serviceTimer=setTimeout(()=>{if(id===seq)void loadServices(id);},2000);
        return;
      }
      policyTable('service-plugins',['Плагин','Пакет GFW','Пакет ОС','Действия'],data.entries.map(entry=>{
        const actions=node('div','','ops-tools');
        if(entry.installed)actions.append(btn('Настроить',()=>{location.hash=entry.id;}));
        actions.append(btn(entry.installed?'Удалить':'Установить',()=>changeService(entry,data.release)));
        return [services[entry.id],entry.installed||'Доступен '+data.release,entry.engine||'Будет установлен',actions];
      }),'Нет доступных системных плагинов');
    }catch(e){
      if(id!==seq)return;
      result.textContent=e.message;
      $('service-plugins').replaceChildren();
    }
  }
  $('service-refresh').onclick=()=>loadServices(seq);
  const headers=['Название','Тип','Версия','Назначение','Действия'];
  const row=(m,buttons)=>[m.name,m.kind==='report'?'Отчёт':'Фильтр',String(m.version),m.description,buttons];
  async function page(key,force=false){
    const id=++seq;
    clearTimeout(serviceTimer);
    if(key!=='plugins')return;
    void loadServices(id);
    $('plugin-error').textContent='';$('plugin-source').textContent='Загрузка…';
    $('plugin-list').replaceChildren();$('plugin-installed').replaceChildren();
    try{
      const data=await api(force?'/plugins/refresh':'/plugins',force?{method:'POST',body:'{}'}:{});
      if(id!==seq)return;
      $('plugin-source').textContent=!data.external?'Встроенный каталог':data.error?'Зеркало недоступно':'Подпись проверена · действует до '+new Date(data.expires).toLocaleString('ru');
      $('plugin-error').textContent=data.error+(data.error&&data.available.length?' · Последний проверенный каталог до '+new Date(data.expires).toLocaleString('ru'):'');
      for(const [k,v] of Object.entries(data.source))fields.namedItem(k).value=v;
      fields.mode.onchange();
      if(data.external)$('plugin-source').textContent+=' · Проверка '+new Date(data.checked).toLocaleString('ru');
      policyTable('plugin-installed',headers,data.installed.map(m=>{
        const actions=node('div','','ops-tools');
        actions.append(btn('Открыть',()=>open(m)),btn('Удалить',()=>change('DELETE',m,m)));
        return row(m,actions);
      }),'Выберите плагин в каталоге');
      policyTable('plugin-list',headers,data.available.map(m=>{
        const prev=data.installed.find(p=>p.id===m.id);
        const missing=Object.entries(m.requires||{}).filter(([dep,min])=>!data.installed.some(p=>p.id===dep&&p.version>=min));
        if(prev&&prev.version>=m.version)return row(m,prev.version===m.version&&prev.digest!==m.digest?'Содержимое версии отличается':'Установлена v'+prev.version);
        return row(m,missing.length?'Требуется '+missing.map(([dep,min])=>dep+' ≥ '+min).join(', '):btn(prev?'Обновить с v'+prev.version:'Установить',()=>change('PUT',m,prev)));
      }),'Нет доступных плагинов');
    }catch(e){if(id===seq)$('plugin-error').textContent=e.message;}
  }
  $('plugin-refresh').onclick=()=>page('plugins',true);
  return {page};
})();
