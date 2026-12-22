'use strict';

const netDiagnostics = (() => {
  const inputs = {
    ping: ['Проверка доступности', 'Шлюз отправит ICMP-запросы к одному узлу. Время ожидания каждого ответа — 1 с.'],
    traceroute: ['Путь до узла', 'По одному ICMP-запросу на каждый переход. Промежуточный узел может пропустить запрос без ответа.'],
    dnslookup: ['Запрос DNS', 'Используются системные DNS-серверы шлюза. Для обратного поиска выберите PTR и введите IP-адрес.'],
    neighbors: ['Соседи шлюза', 'Кэш ARP для IPv4 и NDP для IPv6. Нажмите на IP, чтобы открыть Ping с выбранным интерфейсом.'],
    liveroutes: ['Действующие маршруты', 'Все таблицы ядра Linux. Для изменения конфигурации откройте «Статические маршруты».'],
    vpncheck: ['Состояние туннелей', 'Для WireGuard активны пиры с рукопожатием за последние 3 минуты. Для OpenVPN показаны счётчики текущих сеансов.']
  };
  const names = {dnslookup:'dns',liveroutes:'routes',vpncheck:'vpn'};
  const field = key => $('nd-' + key);
  const post = (body,signal) => api('/diagnostics/run',{method:'POST',body:JSON.stringify(body),signal});
  const time = date => new Date(date).toLocaleString('ru-RU');
  const ms = n => n.toLocaleString('ru-RU',{maximumFractionDigits:3})+' мс';
  const recent = new Map();
  const active = name => ['ping','traceroute','dnslookup'].includes(name);
  const pageSize = 25;
  let current = '', rows = [], offset = 0, controller, exportJob;
  let selected = '', family = '', target = '';
  const badge = (text,ok) => node('span',text,ok?'nd-good':'nd-warn');
  const link = (text,page) => {
    const a = node('a',text);
    a.href = '#'+page;
    return a;
  };
  const address = (ip,iface) => {
    if (!ip) return '—';
    const a = link(ip,'ping');
    a.addEventListener('click',()=>{selected=iface;target=ip;family='';});
    return a;
  };
  function error(text='') {
    field('error').textContent=text;
    field('error').hidden=!text;
  }
  function busy(running) {
    field('run').disabled=running;
    field('stop').hidden=!running;
    for(const input of field('form').querySelectorAll('input,select')) input.disabled=running;
  }
  function table(headers,items,empty='Нет записей',monospace=[]) {
    const head=node('tr','');
    for(const h of headers) head.append(node('th',h));
    field('head').replaceChildren(head);
    const body=field('rows');
    body.replaceChildren();
    if(!items.length) {
      const row=node('tr',''), td=node('td',empty,'empty');
      td.colSpan=headers.length;
      row.append(td);body.append(row);
    }
    for(const item of items) {
      const row=node('tr','');
      item.forEach((value,i)=>{
        const td=node('td','',monospace.includes(i)?'nd-address':'');
        td.append(value ?? '—');
        row.append(td);
      });
      body.append(row);
    }
    field('output').hidden=false;
  }
  function showResult(data) {
    const r=data.request;
    field('time').textContent=time(data.time);
    field('result-title').textContent=r.target+(r.interface?' · '+r.interface:'')+(r.record?' · '+r.record:'');
    field('pager').hidden=true;
    if(r.tool==='dns') {
      field('summary').textContent=[data.dns_code,data.resolver,ms(data.ms||0)].join(' · ');
      table(['Имя','Тип','TTL, с','Значение'],(data.answers||[]).map(a=>[a.name,a.type,a.ttl,a.value]),
        data.dns_code==='NXDOMAIN'?'Домен не существует':data.dns_code==='NOERROR'?'Записей этого типа нет':'Ответ DNS-сервера — '+data.dns_code);
      return;
    }
    const trace=r.tool==='traceroute', steps=data.steps||[];
    const replies=steps.filter(s=>s.status==='reply');
    const info=[data.destination];
    if(trace) info.push(replies.length?'Узел достигнут':'Узел не достигнут');
    else {
      info.push('Ответов '+replies.length+' из '+steps.length,'Потери '+Math.round(100*(1-replies.length/steps.length))+'%');
      if(replies.length) info.push('Среднее '+ms(replies.reduce((sum,s)=>sum+s.ms,0)/replies.length));
    }
    field('summary').textContent=info.join(' · ');
    const labels={reply:'Ответ',hop:'Переход',timeout:'Нет ответа',unreachable:'Недоступен'};
    table([trace?'Переход':'Запрос','IP-адрес','Задержка','Статус'],steps.map(s=>[
      s.seq,s.address||'—',s.status==='timeout'?'—':ms(s.ms),badge(labels[s.status],['reply','hop'].includes(s.status))
    ]),'Нет ответов',[1]);
  }
  function draw() {
    const query=field('search').value.toLowerCase().trim();
    const filter=field('filter').value;
    const ip=field('family').value;
    const vpn=current==='vpncheck';
    const filtered=rows.filter(row=>(!filter||filter===(vpn?row.protocol:row.interface))&&
      (vpn||!ip||ip===((row.ip||row.destination).includes(':')?'6':'4'))&&
      (!query||Object.values(row).some(x=>String(x).toLowerCase().includes(query))));
    const slice=filtered.slice(offset,offset+pageSize);
    field('result-title').textContent='Записи';
    field('summary').textContent='Найдено '+filtered.length+' из '+rows.length;
    field('pager').hidden=filtered.length<=pageSize;
    field('range').textContent=(offset+1)+'–'+(offset+slice.length)+' из '+filtered.length;
    field('prev').disabled=offset===0;
    field('next').disabled=offset+pageSize>=filtered.length;
    const empty=rows.length?'По вашему запросу ничего не найдено':'В таблице нет записей';
    if(current==='neighbors') {
      table(['Интерфейс','IP-адрес','MAC-адрес','Состояние'],slice.map(n=>[
        n.interface,address(n.ip,n.interface),n.mac||'—',badge(n.state,!['FAILED','INCOMPLETE','PROBE'].includes(n.state))
      ]),empty,[1,2]);
    } else if(current==='liveroutes') {
      table(['Сеть','Шлюз','Интерфейс','Таблица','Метрика','Протокол','Тип'],slice.map(r=>[
        r.destination,address(r.gateway,r.interface),r.interface||'—',({254:'main',255:'local',253:'default'})[r.table]||r.table,r.metric,r.protocol,r.type
      ]),empty,[0,1]);
    } else if(vpn) {
      const state={up:'Поднят',down:'Остановлен',blocked:'Заблокирован',waiting:'Ожидание',unknown:'Нет данных',ready:'Готов',established:'Подключён'};
      const pages={WireGuard:'peers',OpenVPN:'sessions',IPsec:'ikesessions'};
      table(['VPN','Туннель','Интерфейс','Состояние','Активны','Последнее рукопожатие','Байты ↓ / ↑'],slice.map(v=>[
        link(v.protocol,pages[v.protocol]),v.name,v.interface||'—',badge(state[v.state],['up','ready','established'].includes(v.state)),
        v.state==='unknown'?'—':v.protocol==='WireGuard'?v.sessions+' / '+(v.peers||0):v.sessions,
        v.handshake?time(v.handshake):'—',v.protocol==='IPsec'||v.state==='unknown'?'—':v.rx_bytes.toLocaleString('ru-RU')+' / '+v.tx_bytes.toLocaleString('ru-RU')
      ]),rows.length?empty:'Нет включённых туннелей');
    }
  }
  function renderSnapshot(data) {
    error((data.warnings||[]).join(' · '));
    if(active(current)){
      const select=field('interface');
      select.replaceChildren(new Option('По маршруту',''));
      for(const i of data.interfaces||[]){
        const opt=new Option(i.name+(i.up?'':' · выключен'),i.name);
        opt.disabled=!i.up;
        opt.title=(i.addresses||[]).join(', ');
        select.add(opt);
      }
      if(selected&&!(data.interfaces||[]).some(i=>i.name===selected&&i.up)){
        const missing=new Option(selected+' · недоступен',selected);
        missing.disabled=true;select.add(missing);
        error('Выбранный интерфейс недоступен. Выберите другой интерфейс.');
      }
      select.value=selected;
      return;
    }
    field('time').textContent=time(data.time);
    const vpn=current==='vpncheck';
    rows=data[names[current]||current]||[];
    const options=new Set(rows.map(r=>vpn?r.protocol:r.interface).filter(Boolean));
    const filter=field('filter'), previous=filter.value;
    filter.replaceChildren(new Option('Все',''),...[...options].sort().map(v=>new Option(v,v)));
    if(options.has(previous))filter.value=previous;
    offset=0;draw();
  }
  function stop(){
    controller?.abort();controller=null;
    busy(false);
    field('time').textContent='';
  }
  async function load(request,run){
    stop();
    const job=controller=new AbortController();
    let loadFailed=false;
    error();
    if(run||!active(current))field('output').hidden=true;
    if(request.tool==='interfaces'){
      field('interface').disabled=true;
      field('run').disabled=true;
    }
    if(run){busy(true);field('time').textContent='Выполняется проверка…';}
    else if(!active(current))field('time').textContent='Получение данных…';
    try {
      const data=await post(request,job.signal);
      if(job.signal.aborted)return;
      if(run){recent.set(current,data);showResult(data);}
      else renderSnapshot(data);
    } catch(e) {
      if(!job.signal.aborted){
        loadFailed=true;error(e.message);field('time').textContent='';
        if(request.tool==='interfaces')field('interface').replaceChildren(new Option('Обновите список',''));
      }
    } finally {
      if(job===controller){
        busy(false);controller=null;
        if(request.tool==='interfaces'&&loadFailed)field('run').disabled=true;
        if(request.tool==='interfaces'&&!field('output').hidden&&recent.has(current)){
          field('time').textContent=time(recent.get(current).time);
        }
      }
    }
  }
  function refresh(){
    if(!current||current==='dnslookup'||!field('stop').hidden)return;
    return load({tool:active(current)?'interfaces':names[current]||current},false);
  }
  function clear(){
    field('filter').value='';field('family').value='';field('search').value='';offset=0;
  }
  function page(name){
    if(!current&&!name)return;
    stop();current=name;
    if(!current)return;
    clear();error();rows=[];
    field('output').hidden=true;
    field('title').textContent=inputs[name][0];
    field('hint').textContent=inputs[name][1];
    const trace=name==='traceroute',dns=name==='dnslookup';
    field('target-caption').textContent=dns?'Имя или IP для PTR':'Узел';
    field('target').value=dns?recent.get(name)?.request.target||'':target;
    field('ip').value=family;
    field('filter-label').textContent=name==='vpncheck'?'Протокол':'Интерфейс';
    field('limit-label').textContent=trace?'Макс. переходов':'Запросы';
    field('limit').replaceChildren(...(trace?[8,16,24,30]:[1,3,5]).map(n=>new Option(n,n)));
    field('limit').value=trace?'16':'3';
    const previous=recent.get(name);
    if(previous && (dns || (previous.request.target===target && previous.request.interface===selected))) showResult(previous);
    void refresh();
  }
  field('form').onsubmit=e=>{
    e.preventDefault();
    if(field('run').disabled)return;
    const request={tool:names[current]||current,target:field('target').value.trim()};
    if(current==='dnslookup')request.record=field('record').value;
    else {
      target=request.target;
      if(field('interface').disabled || selected!==field('interface').value || field('interface').selectedOptions[0]?.disabled){error('Выберите доступный интерфейс');return;}
      Object.assign(request,{interface:selected,family:field('ip').value,count:Number(field('limit').value)});
    }
    void load(request,true);
  };
  field('interface').onchange=()=>{selected=field('interface').value;error();};
  field('ip').onchange=()=>{family=field('ip').value;};
  field('target').oninput=()=>{if(current!=='dnslookup')target=field('target').value.trim();};
  field('stop').onclick=()=>{stop();field('time').textContent='Проверка остановлена';};
  field('clear').onclick=()=>{clear();draw();};
  field('next').onclick=()=>{offset+=pageSize;draw();};
  field('prev').onclick=()=>{offset=Math.max(0,offset-pageSize);draw();};
  for(const key of ['search','family','filter'])field(key).oninput=()=>{offset=0;draw();};
  field('export').onclick=()=>{
    field('include').checked=false;
    field('include').disabled=!recent.size;
    field('export-error').textContent='';
    field('dialog').showModal();
  };
  field('dialog').onclose=()=>{exportJob?.abort();exportJob=null;field('save').disabled=false;};
  field('save').onclick=async()=>{
    const job=exportJob=new AbortController();
    field('save').disabled=true;
    try{
      const data=await post({tool:'report'},job.signal);
      if(job.signal.aborted)return;
      if(field('include').checked)data.checks=[...recent.values()];
      const url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:'application/json'}));
      const a=node('a','');a.href=url;a.download='gfw-diagnostics-'+data.time.slice(0,19).replaceAll(':','-')+'Z.json';
      a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
      field('dialog').close();
    }catch(e){if(!job.signal.aborted)field('export-error').textContent=e.message;}
    finally{if(job===exportJob)field('save').disabled=false;}
  };
  function reset(){
    stop();recent.clear();rows=[];selected=family=target=current='';
    field('dialog').close();exportJob?.abort();
    field('form').reset();clear();
    for(const id of ['interface','filter','rows','head','summary','result-title'])field(id).replaceChildren();
    field('output').hidden=true;error();
  }
  return {page,refresh,reset};
})();
