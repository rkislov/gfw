'use strict';

// Each editor changes only the local network draft. The common network toolbar
// owns validation, revision checks, confirmation and rollback.
const advancedTables = {
  uplink: {
    title:'Подключение WAN', single:true,
    hint:'Выберите управляемый Ethernet или VLAN без статического IP. Для статического WAN используйте «Назначения и адреса» и «Шлюзы». PPPoE создаёт gfwppp0 и использует системный пароль pppd.',
    fields:[['interface','Интерфейс','managed'],['mode','Протокол','protocol'],['metric','Метрика','metric'],['user','Логин PPPoE','text','user@provider']],
    empty:'DHCP и PPPoE не настроены. Текущие адреса и маршруты сохраняются.'
  },
  vip: {
    title:'Виртуальные IP', hint:'Дополнительные IPv4 и IPv6 на интерфейсах с основным адресом. Укажите адрес с маской. Для одного адреса используйте /32 или /128.',
    fields:[['interface','Интерфейс','managed'],['address','Виртуальный IP','text','192.0.2.25/32']]
  },
  arp: {
    title:'Статический ARP', hint:'Свяжите адрес из локальной подсети с MAC-адресом устройства. Внешние постоянные записи защищены от замены.',
    fields:[['interface','Интерфейс','link'],['ip','IPv4','text','192.168.10.8'],['mac','MAC-адрес','text','02:00:00:00:00:01']]
  },
  cards: {
    title:'Аппаратные ускорения',hint:'GRO объединяет входящие пакеты. GSO и TSO разделяют исходящие. Для точного захвата можно отключить ускорение. Удаление профиля возвращает исходные значения. MTU задаётся в «Назначениях и адресах».',
    fields:[['interface','Сетевая карта','link'],['gro','GRO','toggle'],['gso','GSO','toggle'],['tso','TSO','toggle']]
  },
  relay: {
    title:'DHCP Relay', single:true, hint:'Пересылает запросы IPv4 на удалённый DHCP-сервер. Перед применением отключите локальный сервер GoDHCP. Проверьте маршруты обратно к клиентской сети и разрешения UDP 67/68.',
    fields:[['interface','От клиентов','link'],['upstream','К серверу','link'],['server','IPv4 сервера','text','10.20.0.2']]
  },
  ntp: {
    title:'Синхронизация времени',single:true,hint:'Укажите до восьми источников времени через запятую. Оставьте подсеть пустой для синхронизации только самого шлюза. Для обслуживания клиентов разрешите UDP 123 в правилах LAN. Требуется свободный chronyd.',
    fields:[['servers','Серверы NTP','text','time.example.org, 192.0.2.2'],['allow','Обслуживать подсеть','text','192.168.10.0/24 · необязательно']]
  },
  ra: {
    title:'Объявления маршрутизатора IPv6',hint:'Для автоматической настройки клиентов назначьте интерфейсу IPv6 из этой сети /64 и включите пересылку IPv6. Проверьте правила ICMPv6.',
    fields:[['interface','Интерфейс','link'],['prefix','Префикс SLAAC','text','2001:db8:1::/64']]
  }
};

function advancedRows(config,key) {
  if (key==='vip') return config.interfaces.flatMap(l=>(l.virtual_ips||[]).map(address=>({interface:l.name,address})));
  if (advancedTables[key].single) return config[key] ? [config[key]] : [];
  return config[key] || [];
}
function setAdvancedRows(config,key,rows) {
  if (key==='vip') {
    for (const l of config.interfaces) {
      const base=l.addresses.filter(a=>!l.virtual_ips?.includes(a));
      const extra=rows.filter(v=>v.interface===l.name).map(v=>v.address);
      l.addresses=base.concat(extra);
      if (extra.length) l.virtual_ips=extra;
      else delete l.virtual_ips;
    }
  } else if (!rows.length) delete config[key];
  else config[key]=advancedTables[key].single ? rows[0] : rows;
  networkMarkDirty();
  networkRender();
}
function mountAdvanced(key,spec) {
  const panel=$('advanced-'+key), form=node('form','','grid gap-4 p-5 sm:grid-cols-2');
  const list=node('div','');
  list.id='advanced-list-'+key;
  form.id='advanced-form-'+key;
  panel.append(node('h2',spec.title),node('p',spec.hint,'wan-hint'),list,form);
  if (key==='uplink') {
    const back=node('a','Вернуться к мастеру подключения ↗','text-link');
    back.href='#setup'; panel.append(back);
  }
  for(const [name,title,type,placeholder] of spec.fields) {
    const label=node('label',title);
    const input=node(['link','managed','protocol','toggle'].includes(type)?'select':'input','');
    input.name=name;
    input.required=name!=='allow';
    if(placeholder) input.placeholder=placeholder;
    if(type==='metric') Object.assign(input,{type:'number',min:1,max:65535,defaultValue:'100'});
    if(type==='protocol') input.append(new Option('DHCP','dhcp'),new Option('PPPoE','pppoe'));
    if(type==='toggle') input.append(new Option('Выключено','off'),new Option('Включено','on'));
    label.append(input); form.append(label);
  }
  const note=node('p',spec.hint,'wan-hint sm:col-span-2');
  const submit=node('button','Внести в черновик','control primary');
  submit.type='submit';form.append(note,submit);
  const fill=(row,index)=>{
    const cfg=networkSnapshot?.config;
    form.dataset.index=String(index);
    for(const [name,,type] of spec.fields){
      const el=form.elements.namedItem(name);
      if(type==='link'||type==='managed'){
        let names=(cfg?.interfaces||[]).map(l=>l.name);
        if(type==='link') names.push(...interfaceNames);
        if(row) names.push(row[name]);
        names=[...new Set(names)].filter(n=>n!=='lo'&&(!['uplink','cards'].includes(key)||n!==networkState?.lan_interface));
        el.replaceChildren(new Option(names.length?'Выберите интерфейс':'Сначала добавьте интерфейс',''),...names.map(n=>new Option(n,n)));
      }
      if(row) el.value=type==='toggle'?(row[name]?'on':'off'):Array.isArray(row[name])?row[name].join(', '):row[name]??'';
    }
    if(key==='uplink') form.elements.mode.onchange();
  };
  if(key==='uplink') form.elements.mode.onchange=()=>{
    const active=form.elements.mode.value==='pppoe';
    form.elements.user.parentElement.hidden=!active;
    form.elements.user.disabled=!active;
  };
  registerEditor(form.id,list.id,spec.title,()=>fill(null,-1));
  spec.render=cfg=>{
    const rows=advancedRows(cfg,key);
    if(spec.single) panel.querySelector('.module-title button').hidden=!!rows.length;
    const values=rows.map((row,i)=>{
      const cells=spec.fields.map(([name,,type])=>type==='toggle'?(row[name]?'Вкл':'Выкл'):type==='protocol'?({dhcp:'DHCP',pppoe:'PPPoE'})[row[name]]:Array.isArray(row[name])?row[name].join(', '):String(row[name]||'—'));
      cells.push(editActions(cells[0],()=>{fill(row,i);showEditor(form.id);},()=>setAdvancedRows(cfg,key,rows.filter((_,idx)=>idx!==i))));
      return cells;
    });
    policyTable(list.id,spec.fields.map(f=>f[1]).concat('Действия'),values,spec.empty||'Записей пока нет.');
  };
  form.onsubmit=e=>{
    e.preventDefault();
    if(!networkSnapshot||networkBusy) return;
    const cfg=networkSnapshot.config;
    const row=Object.fromEntries([...new FormData(form)].map(([k,v])=>[k,v.trim()]));
    if(key==='cards') for(const k of ['gro','gso','tso'])row[k]=row[k]==='on';
    if(key==='ntp') row.servers=row.servers.split(/[\s,]+/).filter(Boolean);
    if(key==='uplink') row.metric=Number(row.metric);
    const rows=advancedRows(cfg,key).slice(), index=Number(form.dataset.index);
    if (index<0) rows.push(row); else rows[index]=row;
    setAdvancedRows(cfg,key,rows);
    finishEditor(form);
  };
}
for(const [key,spec] of Object.entries(advancedTables)) mountAdvanced(key,spec);
function renderAdvanced(config) {for(const spec of Object.values(advancedTables)) spec.render(config);}
