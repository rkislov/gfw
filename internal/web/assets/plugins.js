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
  const ups=$('nut-dialog'), upsForm=$('nut-form'), upsState=$('nut-state'), upsData=$('nut-data');
  let upsTimer,upsSeq=0;
  const labels={OL:'Питание от сети',OB:'Питание от батареи',LB:'Низкий заряд',RB:'Замените батарею',CHRG:'Зарядка',DISCHRG:'Разрядка',BYPASS:'Байпас',OVER:'Перегрузка',OFF:'Отключён',FSD:'Принудительное отключение',ALARM:'Авария',BOOST:'Повышение напряжения',TRIM:'Понижение напряжения',CAL:'Калибровка'};
  function clearUPS(){
    clearTimeout(upsTimer);upsSeq++;
    upsData.replaceChildren();upsState.textContent='';
  }
  async function pollUPS(){
    clearTimeout(upsTimer);
    const id=++upsSeq;
    upsState.textContent='Опрос ИБП…';
    try{
      const data=await api('/plugins/nut/status');
      if(id!==upsSeq)return;
      const state=data['ups.status'].split(/\s+/);
      upsState.className=state.some(v=>['OB','LB','RB','OVER','FSD','ALARM','OFF'].includes(v))?'text-red-700':'text-teal-700';
      upsState.textContent=state.map(v=>labels[v]||v).join(' · ')+' · '+new Date().toLocaleTimeString('ru');
      const value=(k,unit)=>data[k]==null?'—':data[k]+' '+unit;
      const seconds=Number(data['battery.runtime']);
      const metrics=node('dl','','grid gap-4 md:grid-cols-3');
      const rows=[
        ['Модель',data['device.model']||data['ups.model']||'—'],
        ['Заряд батареи',value('battery.charge','%')],['Нагрузка',value('ups.load','%')],
        ['Осталось времени',Number.isFinite(seconds)&&seconds>=0?Math.floor(seconds/60)+' мин '+Math.floor(seconds%60)+' с':'—'],
        ['Входное напряжение',value('input.voltage','В')],['Выходное напряжение',value('output.voltage','В')],
        ['Температура батареи',value('battery.temperature','°C')]
      ];
      for(const [key,val] of rows){
        const item=node('div','','min-w-0');
        item.append(node('dt',key,'text-sm text-slate-600'),node('dd',val,'font-semibold break-all'));
        metrics.append(item);
      }
      upsData.replaceChildren(metrics);
    }catch(e){
      if(id!==upsSeq)return;
      upsData.replaceChildren();upsState.className='text-red-700';upsState.textContent=e.message;
    }
    if(id===upsSeq&&ups.open)upsTimer=setTimeout(pollUPS,30000);
  }
  async function openUPS(){
    clearUPS();
    const id=upsSeq;
    upsForm.reset();ups.showModal();
    upsState.textContent='Загрузка…';
    for(const field of upsForm.elements)field.disabled=true;
    try{
      const cfg=await api('/plugins/nut');
      if(id!==upsSeq)return;
      for(const field of upsForm.elements)field.disabled=false;
      for(const k of ['address','name'])upsForm.elements.namedItem(k).value=cfg[k];
      void pollUPS();
    }catch(e){if(id===upsSeq)upsState.textContent=e.message;}
  }
  upsForm.oninput=()=>{
    clearUPS();$('nut-refresh').disabled=true;
    upsState.className='';upsState.textContent='Сохраните изменения для опроса ИБП.';
  };
  upsForm.onsubmit=async e=>{
    e.preventDefault();clearUPS();
    const id=upsSeq,body=JSON.stringify(Object.fromEntries(new FormData(upsForm)));
    for(const field of upsForm.elements)field.disabled=true;
    try{
      await api('/plugins/nut',{method:'PUT',body});
    }catch(e){
      if(id!==upsSeq)return;
      for(const field of upsForm.elements)field.disabled=false;
      $('nut-refresh').disabled=true;
      upsState.className='text-red-700';upsState.textContent=e.message;
      return;
    }
    if(id!==upsSeq)return;
    for(const field of upsForm.elements)field.disabled=false;
    void pollUPS();
  };
  $('nut-refresh').onclick=pollUPS;
  $('nut-close').onclick=()=>ups.close();
  ups.onclose=clearUPS;
  let serviceTimer, catalog, native;
  const services={'sd-wan':'SD-WAN · Выбор канала по SLA',vpp:'VPP · Маршрутизация и ACL',dpdk:'DPDK · Пакетный ввод и вывод',frr:'FRRouting · Динамическая маршрутизация',ndpi:'nDPI · Контроль приложений',nginx:'Nginx',haproxy:'HAProxy',prometheus:'Prometheus Exporter','qemu-guest-agent':'QEMU Guest Agent','open-vm-tools':'VMware Tools (open-vm-tools)',nut:'ИБП · Network UPS Tools'};
  const descriptions={
    'sd-wan':'Выбор канала и балансировка по задержке, джиттеру и потерям в группах шлюзов.',
    dpdk:'Утилиты DPDK для проверки выделенных портов. Драйверы и резерв памяти не меняются автоматически.',
    vpp:'Экспериментальный транзит на выделенных портах. Нужны совместимые пакеты VPP, core и DPDK из доверенного репозитория ОС.',
    frr:'BGP, OSPF, RIP, IS-IS и BFD. Перед удалением отключите FRR и подтвердите сетевую ревизию.',
    'qemu-guest-agent':'Гостевой агент QEMU/KVM для связи с гипервизором через virtio.',
    'open-vm-tools':'Гостевые службы для VMware ESXi и Workstation.',
    ndpi:'Распознавание приложений и категорий L7 для правил транзита. Требуется nDPI 4.2 и Python 3.',
    nut:'Контроль питания от сети и батареи, заряда, нагрузки и времени автономной работы через NUT.',
    nginx:'Обратный прокси для HTTP и HTTPS.',
    haproxy:'Балансировка HTTP, HTTPS и TCP.',
    prometheus:'Метрики GFW, XDP, GeoIP и IOC · 127.0.0.1:9797/metrics'
  };
  async function changeService(entry,upgrade=false){
    const remove=!!entry.installed&&!upgrade;
    let prompt=remove?'Удалить gfw-'+entry.id+'?':'Установить gfw-'+entry.id+' через APT?';
    if(['dpdk','vpp'].includes(entry.id)){prompt+=remove?' Остановите выделенный транзит перед удалением.':' Нужны пакеты в репозиториях ОС. Транзит запускается отдельно.';}else if(entry.id==='sd-wan'){
      prompt+=remove?' Сначала отключите SD-WAN в группах шлюзов и подтвердите изменения.':' После установки настройте SLA в группах шлюзов. Маршруты автоматически не меняются.';
    }else if(entry.id==='ndpi'){
      prompt+=remove?' Отключите L7 в политике и подтвердите изменения до удаления.':' Классификация включается в правилах МСЭ.';
    }else if(['qemu-guest-agent','open-vm-tools','nut'].includes(entry.id)){
      prompt+=remove?' GFW удалит собственные зависимости, если они больше не нужны. Пакеты, установленные до плагина, останутся.':entry.id==='nut'?' Будет установлен клиент NUT для чтения показателей ИБП.':' Гипервизор получит доступ к функциям гостевой ОС. Устанавливайте только на доверенной платформе.';
    }else if(entry.id==='prometheus'){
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
      const description=[descriptions[entry.id],entry.engine?'Версия в ОС — '+entry.engine+'.':'',entry.status].filter(Boolean).join(' ');
      const busy=native.pending||native.task.running;
      if(entry.installed){
        const actions=node('div','','ops-tools');
        if(entry.id==='dpdk')actions.append(btn('Ускорители',()=>{location.hash='accelerators';}));
        if(entry.id==='vpp')actions.append(btn('Ускорители',()=>{location.hash='accelerators';}));
        if(entry.id==='sd-wan')actions.append(btn('Управление',()=>{location.hash='wanGroups';}));
        if(entry.id==='frr')actions.append(btn('Управление',()=>{location.hash='frr';}));
        if(entry.id==='ndpi')actions.append(btn('Управление',()=>{location.hash='ndpi';}));
        if(entry.id==='nut'&&!busy)actions.append(btn('Настроить',openUPS));
        if(entry.id==='nginx'||entry.id==='haproxy')actions.append(btn('Настроить',()=>{location.hash=entry.id;}));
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
    if(key!=='plugins'){if(ups.open)ups.close();return;}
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
