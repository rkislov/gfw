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
  function dependencyPlan(m,data){
    const changes=new Map(),pending=new Set();
    function visit(item){
      if(pending.has(item.id))throw Error('Циклическая зависимость');
      pending.add(item.id);
      for(const [id,min] of Object.entries(item.requires||{})){
        const old=data.installed.find(p=>p.id===id);
        if(old?.version>=min)continue;
        const dep=data.available.find(p=>p.id===id&&p.version>=min);
        if(!dep)throw Error('В каталоге нужен '+id+' ≥ '+min);
        if(!changes.has(id)){
          visit(dep);
          changes.set(id,{dep,old});
        }
      }
      pending.delete(item.id);
    }
    visit(m);return [...changes.values()];
  }
  async function change(method,m,previous,plan=[]){
    if(!confirm((method==='DELETE'?'Удалить':'Установить')+' «'+m.name+'» v'+m.version+'?'+(plan.length?'\nТакже установить или обновить зависимости\n'+plan.map(({dep})=>dep.name+' · '+dep.id+' v'+dep.version).join('\n'):'')))return;
    const id=seq;
    try{
      await api('/plugins',{method,body:JSON.stringify({id:m.id,digest:m.digest,previous:previous?.digest||'',dependencies:Object.fromEntries(plan.map(({dep,old})=>[dep.id,{digest:dep.digest,previous:old?.digest||''}]))})});
      if(seq===id)void page('plugins');
    }catch(e){if(id===seq)$('plugin-error').textContent=e.message;}
  }
  let serviceTimer, catalog, native;
  const services={nginx:'Nginx',haproxy:'HAProxy',prometheus:'Prometheus Exporter'};
  const descriptions={
    nginx:'Обратный прокси для HTTP и HTTPS.',
    haproxy:'Балансировка HTTP, HTTPS и TCP.',
    prometheus:'Метрики GFW, XDP, GeoIP и IOC · 127.0.0.1:9797/metrics'
  };
  async function changeService(entry,upgrade=false){
    const remove=!!entry.installed&&!upgrade;
    let prompt=remove?'Удалить gfw-'+entry.id+'?':'Установить gfw-'+entry.id+' через APT?';
    if(entry.id==='prometheus'){
      prompt+=remove?' Сбор метрик Prometheus прекратится.':' Метрики будут доступны на шлюзе по адресу 127.0.0.1:9797/metrics.';
    }else if(remove){
      prompt+=' Соединения прервутся. Профиль и TLS останутся на диске.';
      if(entry.dependencies?.length)prompt+=' GFW проверит, какие из этих зависимостей можно удалить: '+entry.dependencies.join(', ')+'.';
    }else{
      prompt+=' Недостающие зависимости будут установлены. Сохранённый профиль запустится снова.';
    }
    if(upgrade)prompt='Обновить gfw-'+entry.id+' до '+entry.release+'? При перезапуске службы возможен разрыв подключений.';
    if(!confirm(prompt))return;
    const id=seq;
    clearTimeout(serviceTimer);
    native.task.running=true;
    $('service-result').textContent='Запуск операции…';
    draw();
    try{
      await api('/updates/plugins/'+(upgrade?'upgrade':remove?'remove':'install'),{method:'POST',body:JSON.stringify({id:entry.id})});
      if(id===seq)void loadServices(id);
    }catch(e){if(id===seq){native.task.running=false;draw();$('service-result').textContent=e.message;}}
  }
  async function loadServices(id){
    clearTimeout(serviceTimer);
    const result=$('service-result');
    try{
      const data=await api('/updates/plugins');
      if(id!==seq)return;
      if(!data.entries&&native)data.entries=native.entries;
      native=data;
      result.classList.toggle('text-red-700',data.task.failed);
      result.textContent=data.pending?'Дождитесь завершения обновления GFW.':data.task.message;
      draw();
      if(data.task.running||data.pending)serviceTimer=setTimeout(()=>{if(id===seq)void loadServices(id);},2000);
    }catch(e){
      if(id!==seq)return;
      result.textContent=e.message;
      native=null;draw();
    }
  }
  const headers=['Название','Тип','Версия','Назначение','Действия'];
  const row=(m,buttons)=>[m.name,m.kind==='report'?'Отчёт':'Фильтр',String(m.version),m.description,buttons];
  function draw(){
    const data=catalog||{installed:[],available:[]};
    const installed=data.installed.map(m=>{
      const actions=node('div','','ops-tools');
      const users=data.installed.filter(x=>Object.hasOwn(x.requires||{},m.id));
      actions.append(btn('Открыть',()=>open(m)),users.length?'Используют '+users.map(x=>x.name).join(', '):btn('Удалить',()=>change('DELETE',m,m)));
      return row(m,actions);
    });
    const available=data.available.map(m=>{
      const prev=data.installed.find(p=>p.id===m.id);
      if(prev&&prev.version>=m.version)return row(m,prev.version===m.version&&prev.digest!==m.digest?'Содержимое версии отличается':'Установлена v'+prev.version);
      try{
        const plan=dependencyPlan(m,data);
        const title=(prev?'Обновить с v'+prev.version:'Установить')+(plan.length?' с зависимостями ('+plan.length+')':'');
        return row(m,btn(title,()=>change('PUT',m,prev,plan)));
      }catch(e){return row(m,e.message);}
    });
    // Only the local updater can provide executable plugins.
    for(const entry of native?.entries||[]){
      if(!Object.hasOwn(services,entry.id))continue;
      const label=()=>node('span','Системный','system-plugin');
      const name=services[entry.id],release=entry.release;
      const description=descriptions[entry.id]+(entry.engine?' Версия в ОС — '+entry.engine+'.':'');
      const busy=native.pending||native.task.running;
      if(entry.installed){
        const actions=node('div','','ops-tools');
        if(entry.id!=='prometheus')actions.append(btn('Настроить',()=>{location.hash=entry.id;}));
        if(!busy&&entry.upgradeable)actions.append(btn('Обновить до '+release,()=>changeService(entry,true)));
        if(!busy)actions.append(btn('Удалить',()=>changeService(entry)));
        installed.push([name,label(),entry.installed,[description,entry.conflict,entry.dependencies?.length?"Зависимости GFW — "+entry.dependencies.join(", "):""].filter(Boolean).join(" "),actions]);
      }
      available.push([name,label(),release,description,entry.installed?(entry.conflict|| (entry.upgradeable?'Есть обновление':'Установлен')):busy?'Ожидание':btn('Установить',()=>changeService(entry))]);
    }
    policyTable('plugin-installed',headers,installed,'Выберите плагин в каталоге');
    const type=$('plugin-type').value;
    const visible=available.filter(r=>!type||(typeof r[1]==='string'?r[1]:'Системный')===type);
    $('plugin-count').textContent='Показано '+visible.length+' из '+available.length+' · Установлено '+installed.length;
    policyTable('plugin-list',headers,visible,'Нет плагинов этого типа');
  }
  async function page(key,force=false){
    const id=++seq;
    clearTimeout(serviceTimer);
    if(key!=='plugins')return;
    catalog=native=null;
    $('plugin-error').textContent='';$('plugin-source').textContent='Загрузка…';
    $('service-result').textContent='';
    $('plugin-list').replaceChildren();$('plugin-installed').replaceChildren();
    void loadServices(id);
    try{
      const data=await api(force?'/plugins/refresh':'/plugins',force?{method:'POST',body:'{}'}:{});
      if(id!==seq)return;
      $('plugin-source').textContent=!data.external?'Встроенный каталог':data.error?'Зеркало недоступно':'Подпись проверена · действует до '+new Date(data.expires).toLocaleString('ru');
      $('plugin-error').textContent=data.error+(data.error&&data.available.length?' · Последний проверенный каталог до '+new Date(data.expires).toLocaleString('ru'):'');
      for(const [k,v] of Object.entries(data.source))fields.namedItem(k).value=v;
      fields.mode.onchange();
      if(data.external)$('plugin-source').textContent+=' · Проверка '+new Date(data.checked).toLocaleString('ru');
      catalog=data;draw();
    }catch(e){if(id===seq){$('plugin-error').textContent=e.message;$('plugin-source').textContent='';}}
  }
  $('plugin-type').onchange=draw;
  $('plugin-refresh').onclick=()=>page('plugins',true);
  return {page};
})();
