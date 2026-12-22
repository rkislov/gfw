'use strict';
let networkSnapshot = null, networkDirty = false, networkState = null, networkBusy = false, networkEdit = 0;
const linkTypes = {physical:'Ethernet', vlan:'VLAN', bridge:'Мост', bond:'Агрегация'};
function networkMarkDirty() { networkDirty = true; networkEdit++; $('network-dirty').textContent = 'Есть несохранённые изменения сети'; $('network-preview').hidden = true; networkButtons(); }
function networkButtons() {
  $('network-save').disabled = networkBusy || !networkSnapshot || !networkDirty;
  $('network-apply').disabled = networkBusy || networkDirty || !canApplyRevision(networkSnapshot, networkState);
  $('network-confirm').disabled = networkBusy || networkState?.pending?.kind !== 'network' || networkState?.pending?.status !== 'pending';
  $('network-rollback').disabled = networkBusy || networkState?.pending?.kind !== 'network';
}
function networkCount() {
  const p = networkState?.pending; if (!p) return;
  const seconds = Math.max(0, Math.ceil((Date.parse(p.deadline)-Date.now())/1000));
  $('network-countdown').textContent = p.status === 'pending' ? `До автоматического отката: ${seconds} сек.` : (changeLabels[p.status] || p.status);
  if (seconds === 0) $('network-confirm').disabled = true;
}
async function networkPoll() {
  if (!isAdmin() || $('app').hidden) return;
  try {
    networkState = await api('/network/state'); const s = networkState;
    $('network-state').textContent = s.enabled ? `${s.backend === "netplan" ? "Netplan" : "etcnet"} · ${revisionLabel(networkSnapshot?.revision,s)}` : 'Сетевое применение на агенте отключено. Доступны инвентаризация и черновик.';
    $('network-lan').textContent = s.enabled ? `Защищённый LAN: ${s.lan_interface}. Его нельзя удалить, выключить или включить в другой мост. ${s.backend === "netplan" ? "LAN и его зависимости ведёт исходный профиль Ubuntu." : "Существующий IP LAN должен сохраниться."}` : '';
    $('network-pending').hidden = !s.pending;
    const own = s.pending?.kind === 'network';
    $('network-confirm').hidden = !own; $('network-rollback').hidden = !own;
    if (s.pending) $('network-pending-text').textContent = `${own ? 'Изменение сети' : (s.pending.kind === 'wireguard' ? 'Изменение VPN — откройте WireGuard' : s.pending.kind === 'services' ? 'Изменение DNS/DHCP — откройте раздел сервисов' : 'Изменение firewall — откройте межсетевой экран')}: ${changeLabels[s.pending.status] || s.pending.status} · ревизия ${s.pending.revision}${s.pending.error ? ' · '+s.pending.error : ''}`;
    $('network-history').replaceChildren(...s.history.filter(r => r.kind === 'network').slice(-5).reverse().map(r => node('p', `${changeLabels[r.status] || r.status} · ревизия ${r.revision}${r.error ? ' · '+r.error : ''}`)));
    renderWANStatus(s);
  } catch (err) { networkState = null; renderWANStatus(null); $('network-state').textContent = err.message + '. Таймер незавершённого изменения продолжает работать в агенте.'; }
  networkButtons(); networkCount();
}
async function refreshNetwork() {
  if (!networkDirty) { networkSnapshot = await api('/network/config'); networkRender(); }
  await networkPoll();
}
function networkRender() {
  if (!networkSnapshot) return;
  const mw=networkSnapshot.config.multi_wan||{enabled:false,mode:'failover',interval_seconds:10,timeout_millis:1500,failure_count:3,recovery_count:2,wans:[]};
  $('multiwan-enabled').checked=!!mw.enabled;$('multiwan-mode').value=mw.mode||'failover';$('multiwan-interval').value=mw.interval_seconds||10;$('multiwan-timeout').value=mw.timeout_millis||1500;$('multiwan-failures').value=mw.failure_count||3;$('multiwan-recoveries').value=mw.recovery_count||2;
  renderWANConfig(mw);
  const qos=networkSnapshot.config.qos||{interfaces:[]};$('qos-interface-list').replaceChildren();$('qos-class-list').replaceChildren();
  const select=$('qos-class-form').elements.interface;select.replaceChildren(...qos.interfaces.map(q=>{const o=document.createElement('option');o.value=q.name;o.textContent=q.name;return o;}));
  for(const q of qos.interfaces){const row=node('div','','flex flex-wrap items-center justify-between gap-3 py-3 text-sm');row.append(node('span',`${q.name} · ${(q.rate_bps/1e6).toFixed(2)} Мбит/с · классов ${q.classes.length}`));const del=node('button','Удалить интерфейс QoS','text-xs text-slate-500');del.addEventListener('click',()=>{networkSnapshot.config.qos.interfaces=networkSnapshot.config.qos.interfaces.filter(x=>x.name!==q.name);networkMarkDirty();networkRender();});row.append(del);$('qos-interface-list').append(row);for(const cl of q.classes){const item=node('div','','flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 py-2 text-xs');item.append(node('span',`${q.name} · ${cl.name} · ${cl.source||'любой источник'} → ${cl.destination||'любое назначение'} · ${cl.protocol.toUpperCase()}${cl.destination_port?':'+cl.destination_port:''} · гарантия ${(cl.min_rate_bps/1e6).toFixed(2)} / максимум ${(cl.max_rate_bps/1e6).toFixed(2)} Мбит/с · приоритет ${cl.priority}`));const remove=node('button','Удалить класс','text-teal-800');remove.addEventListener('click',()=>{const iface=networkSnapshot.config.qos.interfaces.find(x=>x.name===q.name);iface.classes=iface.classes.filter(x=>x.id!==cl.id);networkMarkDirty();networkRender();});item.append(remove);$('qos-class-list').append(item);}}
  if(!qos.interfaces.length)$('qos-interface-list').append(node('p','Интерфейсы QoS не настроены.','py-3 text-sm text-slate-500'));
  const config = networkSnapshot.config;
  renderAdvanced(config);
  const links = config.interfaces.map(link => {
    const edit = () => {
      const form = $('network-link-form');
      for (const key of ['name','type','parent','mtu']) form.elements[key].value = link[key] ?? '';
      form.elements.bond_mode.value = link.bond_mode || 'active-backup';
      form.elements.vlan.value = link.vlan || '';
      form.elements.up.value = link.up ? 'yes' : 'no';
      form.elements.addresses.value = link.addresses.filter(a=>!link.virtual_ips?.includes(a)).join('\n');
      form.elements.members.value = link.members.join(', ');
      form.elements.adopt.checked = link.adopt;
      showEditor('network-link-form');
    };
    const remove = () => {
      config.interfaces = config.interfaces.filter(item => item !== link);
      networkMarkDirty();
      networkRender();
    };
    return [link.name,linkTypes[link.type],link.up ? 'Включён' : 'Выключен',
      link.addresses.join(', ') || (config.uplink?.interface===link.name ? config.uplink.mode.toUpperCase() : '—'),link.parent ? link.parent + ' / VLAN ' + link.vlan : link.members.join(', ') || '—',
      String(link.mtu),editActions(link.name,edit,remove)];
  });
  policyTable('network-links',['Имя','Тип','Состояние','Адреса','Родитель / порты','MTU','Действия'],links,'Интерфейсы под управлением GFW пока не добавлены.');
  const routes = config.routes.map(r => {
    const remove = () => {
      if (config.multi_wan?.wans?.some(w=>wanRoute(r,w))) return message('Сначала удалите шлюз на вкладке «Шлюзы».');
      config.routes = config.routes.filter(item => item !== r);
      networkMarkDirty();
      networkRender();
    };
    return [r.destination,r.gateway || 'Напрямую',r.interface,String(r.metric),editActions(r.destination,null,remove)];
  });
  policyTable('network-routes',['Сеть назначения','Шлюз','Интерфейс','Метрика','Действия'],routes,'Статические маршруты не добавлены.');
}
function ensureQoS(){if(!networkSnapshot.config.qos)networkSnapshot.config.qos={interfaces:[]};return networkSnapshot.config.qos;}
$('qos-interface-form').addEventListener('submit',e=>{e.preventDefault();if(!networkSnapshot)return;const f=new FormData(e.target),name=f.get('name').trim(),rate=Math.round(Number(f.get('rate_mbit'))*1e6),qos=ensureQoS();let q=qos.interfaces.find(x=>x.name===name);if(q)q.rate_bps=rate;else qos.interfaces.push({name,rate_bps:rate,classes:[]});networkMarkDirty();networkRender();finishEditor(e.target);e.target.reset();});
$('qos-class-form').addEventListener('submit',e=>{e.preventDefault();if(!networkSnapshot)return;const f=new FormData(e.target),qos=ensureQoS(),iface=qos.interfaces.find(x=>x.name===f.get('interface'));if(!iface){message('Сначала добавьте интерфейс QoS.');return;}iface.classes.push({id:crypto.randomUUID().replaceAll('-',''),name:f.get('name').trim(),source:f.get('source').trim(),destination:f.get('destination').trim(),protocol:f.get('protocol'),destination_port:Number(f.get('destination_port')||0),min_rate_bps:Math.round(Number(f.get('min_rate_mbit'))*1e6),max_rate_bps:Math.round(Number(f.get('max_rate_mbit'))*1e6),priority:Number(f.get('priority'))});networkMarkDirty();networkRender();finishEditor(e.target);e.target.reset();});
$('network-link-form').addEventListener('submit',e=>{
  e.preventDefault();if(!networkSnapshot)return;
  const f=new FormData(e.target),type=f.get('type');
  const l={name:f.get('name').trim(),type,parent:type==='vlan'?f.get('parent').trim():'',vlan:type==='vlan'?Number(f.get('vlan')):0,members:['bridge','bond'].includes(type)?f.get('members').split(/[\s,]+/).filter(Boolean):[],bond_mode:type==='bond'?f.get('bond_mode'):'',mtu:Number(f.get('mtu')),up:f.get('up')==='yes',addresses:f.get('addresses').split(/[\s,]+/).filter(Boolean),adopt:f.has('adopt')};
  const i=networkSnapshot.config.interfaces.findIndex(x=>x.name===l.name);const vip=networkSnapshot.config.interfaces[i]?.virtual_ips;
  if(vip?.length){l.virtual_ips=vip;l.addresses.push(...vip);}
  if(i<0)networkSnapshot.config.interfaces.push(l);else networkSnapshot.config.interfaces[i]=l;networkMarkDirty();networkRender();finishEditor(e.target);e.target.reset();
});
$('network-link-reset').addEventListener('click',()=>$('network-link-form').reset());
$('network-route-form').addEventListener('submit',e=>{e.preventDefault();if(!networkSnapshot)return;const f=new FormData(e.target);networkSnapshot.config.routes.push({destination:f.get('destination').trim(),gateway:f.get('gateway').trim(),interface:f.get('interface').trim(),metric:Number(f.get('metric'))});networkMarkDirty();networkRender();finishEditor(e.target);e.target.reset();});
$('network-save').addEventListener('click',async()=>{
  if(!networkSnapshot||networkBusy)return;networkBusy=true;networkButtons();
  const controls=[...$('page-network').querySelectorAll('button,input,select,textarea')].map(el=>[el,el.disabled]);for(const [el]of controls)el.disabled=true;
  try{networkSnapshot=await api('/network/config',{method:'PUT',headers:{'If-Match':JSON.stringify(String(networkSnapshot.revision))},body:JSON.stringify(networkSnapshot.config)});networkDirty=false;$('network-dirty').textContent='Нет несохранённых изменений';networkRender();message('Черновик сети сохранён. Для изменения Linux выполните проверку и применение.');}
  catch(err){message(err.message);}
  finally{for(const[el,disabled]of controls)if(el.isConnected)el.disabled=disabled;networkBusy=false;networkButtons();}
});
$('network-plan').addEventListener('click',async()=>{if(!networkSnapshot)return;const version=networkEdit;try{const p=await api('/network/plan',{method:'POST',body:JSON.stringify(networkSnapshot.config)});if(version!==networkEdit)return;let text=[...p.warnings,...p.actions].join('\n');if(p.protected.length)text+='\n\nЗащищены: '+p.protected.join(', ');for(const[name,files]of Object.entries(p.files)){for(const[file,body]of Object.entries(files))text+=`\n\n${p.backend === "netplan" ? name : "/etc/net/ifaces/" + name}/${file}\n${body}`;}$('network-preview-text').textContent=text;$('network-preview').hidden=false;}catch(err){message(err.message);}});
$('network-apply').addEventListener('click',async()=>{
  const timeout=Number($('network-timeout').value);if(!Number.isInteger(timeout)||timeout<30||timeout>600){message('Срок подтверждения должен быть 30–600 секунд.');return;}if(networkDirty||!networkSnapshot)return;networkBusy=true;networkButtons();
  try{await api('/network/apply',{method:'POST',body:JSON.stringify({id:crypto.randomUUID(),revision:networkSnapshot.revision,timeout_seconds:timeout})});message('Сеть применена временно. Проверьте доступ к панели и подтвердите изменение.');}catch(err){message(err.message);}finally{networkBusy=false;await networkPoll();await pollChanges();if(location.hash==='#ntp')void refreshClock();}
});
for(const[id,action]of [['network-confirm','confirm'],['network-rollback','rollback']])$(id).addEventListener('click',async()=>{
  const p=networkState?.pending;if(p?.kind!=='network')return;networkBusy=true;networkButtons();try{await api(`/network/changes/${encodeURIComponent(p.id)}/${action}`,{method:'POST',body:'{}'});message(action==='confirm'?'Сеть подтверждена и сохранена.':'Предыдущая сеть и конфигурация восстановлены.');}catch(err){message(err.message);}finally{networkBusy=false;await networkPoll();await pollChanges();if(location.hash==='#ntp')void refreshClock();}
});
setInterval(()=>{if(!networkBusy)networkPoll();},3000);setInterval(networkCount,1000);

function resetNetwork() { clockSample = null; networkSnapshot = null; networkDirty = false; networkState = null; networkBusy = false; $('network-dirty').textContent = 'Нет несохранённых изменений'; }
