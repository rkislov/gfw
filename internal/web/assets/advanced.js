'use strict';

// Each editor changes only the local network draft. The common network toolbar
// owns validation, revision checks, confirmation and rollback.
const advancedTables = {
  vrrp:{
    title:'Пара VRRP',single:true,
    hint:'Укажите основной IPv4 с маской. На втором узле поменяйте адреса местами, задайте тот же VRID и меньший приоритет. Разрешите VRRP (112) между узлами в обоих направлениях. Для синхронизации соединений нужны conntrackd и изолированный канал UDP 3780 между узлами. Для арбитра настройте /etc/gfw/ha-lease на обоих узлах.',
    fields:[['interface','Интерфейс','link'],['local','Адрес узла','text','10.2.0.2/24'],['peer','Сосед','text','10.2.0.3'],['vip','Общий IPv4','text','10.2.0.254'],['vrid','VRID','metric'],['priority','Приоритет','metric'],['conntrack','Синхронизация соединений','toggle'],['witness','Обязательный арбитр VIP','toggle']]
  },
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
    if(type==='metric') Object.assign(input,{type:'number',min:1,max:key==='vrrp'?(name==='vrid'?255:254):65535,defaultValue:name==='vrid'?'51':'100'});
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
    if(key==='vrrp'){row.conntrack=row.conntrack==='on';row.witness=row.witness==='on';row.vrid=Number(row.vrid);row.priority=Number(row.priority);}
    if(key==='uplink') row.metric=Number(row.metric);
    const rows=advancedRows(cfg,key).slice(), index=Number(form.dataset.index);
    if (index<0) rows.push(row); else rows[index]=row;
    setAdvancedRows(cfg,key,rows);
    finishEditor(form);
  };
}
for(const [key,spec] of Object.entries(advancedTables)) mountAdvanced(key,spec);
function renderAdvanced(config) {renderNTP(config);for(const spec of Object.values(advancedTables)) spec.render(config);}

async function showVirtualIP(pair){
  const el=$('ha-status');
  if(!pair){el.textContent='Подтверждённой пары нет';return;}
  try{
    const link=(await api('/interfaces')).find(l=>l.name===pair.interface);
    const active=link?.addresses.some(a=>a.split('/')[0]===pair.vip);
    el.textContent=pair.vip+' · '+(!link?.up?'Интерфейс недоступен':active?'Адрес на этом узле':'На этом узле адрес отсутствует');
  }catch(e){el.textContent=e.message;}
}
$('ha-import').onclick=async()=>{
  const result=$('ha-result');
  try{
    if(!snapshot||dirty||savingPolicy||firewallState?.pending)throw new Error('Сначала завершите изменения правил.');
    const data=await api('/ha/preview',{method:'POST',body:'{}'});
    if(!snapshot||snapshot.revision!==data.local||dirty||savingPolicy||firewallState?.pending)throw new Error('Обновите политику и повторите.');
    if(!confirm('Сосед, ревизия №'+data.peer+'. Новых групп '+(data.added||0)+'. Заменить в черновике правила транзита ('+data.count+'), NAT ('+data.config.nat.length+') и действие транзита ('+data.config.default_forward+')?'))return;
    snapshot.config=data.config;markDirty();renderRules();
    result.textContent='Проверьте правила, затем сохраните и примените черновик.';location.hash='firewall';
  }catch(e){result.textContent=e.message;}
};


let pairTimer, pairSequence=0;
async function comparePair(){
  const seq=++pairSequence;
  clearTimeout(pairTimer);
  const el=$('ha-pair');
  $('ha-check').disabled=true;
  el.textContent='Проверяем состояние пары…';
  $('ha-nodes').replaceChildren();
  try{
    const pair=await api('/ha/pair');
    if(seq!==pairSequence||location.hash!=='#vrrp'||$('app').hidden)return;
    const row=(name,n)=>[name,n.vip||'—',n.vrid||'—',n.master==null?'Нет данных':n.master?'Активный':'Резервный',
      n.revision||'Нет подтверждения',n.digest?.slice(0,12)||'—'];
    policyTable('ha-nodes',['Узел','VIP','VRID','Роль','Ревизия','Транзит и NAT'],[row('Этот узел',pair.local),row('Сосед',pair.peer)]);
    el.classList.toggle('text-red-700',pair.status.includes('Конфликт'));
    el.textContent=pair.status+' · Синхронизация '+({apply:'с применением',draft:'в черновик'}[pair.sync]||'вручную')+' · '+new Date().toLocaleTimeString('ru');
  }catch(e){if(seq===pairSequence)el.textContent=e.message;}
  finally{
    if(seq===pairSequence){
      $('ha-check').disabled=false;
      if($('ha-watch').checked)pairTimer=setTimeout(()=>{
        if(location.hash==='#vrrp'&&!$('app').hidden)void comparePair();
      },30000);
    }
  }
}
$('ha-check').onclick=comparePair;
$('ha-watch').onchange=()=>{clearTimeout(pairTimer);if($('ha-watch').checked)void comparePair();};
window.addEventListener('hashchange',()=>{
  clearTimeout(pairTimer);pairSequence++;
  $('ha-watch').checked=false;$('ha-check').disabled=false;
  $('ha-pair').textContent='';$('ha-nodes').replaceChildren();
});
