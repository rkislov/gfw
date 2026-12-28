'use strict';
let wgSnapshot=null,wgState=null,wgDirty=false,wgBusy=false,wgEdit=0;
const wgSplit=s=>String(s||'').split(/[\s,]+/).filter(Boolean);
const wgID=()=>crypto.randomUUID().replaceAll('-','');
function wgMark(){wgDirty=true;wgEdit++;$('wg-dirty').textContent='Есть несохранённые изменения WireGuard';$('wg-preview').hidden=true;wgButtons();}
function wgButtons(){
 if (location.hash === '#wgdevice') wgDeviceUpdate();
 $('wg-save').disabled = wgBusy || !wgSnapshot || !wgDirty;
  $('wg-apply').disabled = wgBusy || wgDirty || !canApplyRevision(wgSnapshot, wgState);
 $('wg-confirm').disabled=wgBusy||wgState?.pending?.kind!=='wireguard'||wgState?.pending?.status!=='pending';$('wg-rollback').disabled=wgBusy||wgState?.pending?.kind!=='wireguard';
 for(const id of ['wg-tunnel-key','wg-client-key','wg-psk-key'])$(id).disabled=wgBusy||!wgState?.enabled;
}
function wgCount(){const p=wgState?.pending;if(!p)return;const left=Math.max(0,Math.ceil((Date.parse(p.deadline)-Date.now())/1000));$('wg-countdown').textContent=`До автоматического отката: ${left} сек.`;if(!left)$('wg-confirm').disabled=true;}
async function wgPoll(){if(!isAdmin()||$('app').hidden)return;try{wgState=await api('/wireguard/state');const s=wgState;$('wg-state').textContent=s.enabled?`${revisionLabel(wgSnapshot?.revision,s)}${s.runtime_error?' Ошибка: '+s.runtime_error:''}`:'Применение VPN отключено. Нужен Linux-агент с -enable-wireguard.';$('wg-pending').hidden=!s.pending;const own=s.pending?.kind==='wireguard';$('wg-confirm').hidden=!own;$('wg-rollback').hidden=!own;if(s.pending)$('wg-pending-text').textContent=`${own?'Изменение WireGuard':'Другое изменение — завершите его в соответствующем разделе'} · ${changeLabels[s.pending.status]||s.pending.status}${s.pending.error?' · '+s.pending.error:''}`;wgRenderList();}catch(e){wgState=null;$('wg-state').textContent=e.message+'. Таймер отката продолжает работать в агенте.';}wgButtons();wgCount();}
function wgAction(label,fn,disabled=false){const b=node('button',label,'text-xs text-teal-800 disabled:opacity-40');b.disabled=disabled;b.addEventListener('click',fn);return b;}
function wgRenderList() {
  if (!wgSnapshot) return;
  const config = wgSnapshot.config, peers = [];
  function edit(id, item, tunnel) {
    const form = $(id);
    form.reset();
    for (const [key,value] of Object.entries(item)) {
      const field = form.elements[key];
      if (!field) continue;
      if (field.type === 'checkbox') field.checked = value;
      else field.value = Array.isArray(value) ? value.join('\n') : value;
    }
    if (tunnel) {
      form.elements.tunnel_id.value = tunnel.id;
      $('wg-psk-label').textContent = item.psk_ref ? 'PSK сохранён в агенте' : 'PSK не выбран';
    }
    if (id === 'wg-peer-form') wgValidateNetworks();
    showEditor(id);
  }
  const tunnels = config.tunnels.map(t => {
    const runtime = wgState?.runtime?.find(x => x.name === t.name);
    for (const p of t.peers) {
      const live = runtime?.peers?.find(x => x.public_key === p.public_key);
      const remove = () => {
        t.peers = t.peers.filter(x => x.id !== p.id);
        wgMark();
        wgRender();
      };
      const controls = editActions(p.name,() => edit('wg-peer-form',p,t),remove);
      controls.prepend(wgAction('Скачать профиль',() => wgDownload(t.id,p.id),
        wgBusy || wgDirty || !p.key_ref || !!wgState?.pending || wgState?.confirmed_revision !== wgSnapshot.revision));
      peers.push([p.name,t.name,p.enabled ? 'Включён' : 'Выключен',p.allowed_ips.join(', '),live?.endpoint || p.endpoint || '—',
        live?.gateway_keepalive == null ? '—' : live.gateway_keepalive ? live.gateway_keepalive + ' с' : 'Выкл.',
        live?.last_handshake ? new Date(live.last_handshake).toLocaleString('ru-RU') : '—',
        live ? dataUnits.bytes(live.rx_bytes, live.tx_bytes) : '—',controls]);
    }
    const remove = () => {
      config.tunnels = config.tunnels.filter(x => x.id !== t.id);
      wgMark();
      wgRender();
    };
    return [t.name,t.enabled ? 'Включён' : 'Выключен','UDP/' + t.listen_port,t.addresses.join(', '),
      node('code',t.public_key,'text-xs'),String(t.peers.length),editActions(t.name,() => edit('wg-tunnel-form',t),remove)];
  });
  policyTable('wg-tunnels',['Имя','Состояние','Порт','Адреса','Публичный ключ','Пиры','Действия'],tunnels,'Туннелей пока нет.');
  policyTable('wg-peers',['Пир','Туннель','Состояние','Разрешённые сети','Узел','Keepalive шлюза','Рукопожатие','Трафик ↓ / ↑','Действия'],peers,
    tunnels.length ? 'Пиров пока нет.' : 'Сначала добавьте туннель WireGuard.');
}
function wgRender(){wgRenderList();wgDeviceInit();const select=$('wg-peer-form').elements.tunnel_id,selected=select.value;select.replaceChildren();for(const t of wgSnapshot?.config.tunnels||[]){const o=node('option',t.name);o.value=t.id;select.append(o);}if([...select.options].some(x=>x.value===selected))select.value=selected;}
async function refreshWireGuard(){if(!wgDirty){wgSnapshot=await api('/wireguard/config');wgRender();}await wgPoll();}
$('wg-tunnel-form').addEventListener('submit',e=>{e.preventDefault();if(!wgSnapshot)return;const f=new FormData(e.target);if(!f.get('key_ref')){message('Сначала создайте ключ туннеля на агенте.');return;}const id=f.get('id')||wgID(),old=wgSnapshot.config.tunnels.find(t=>t.id===id),t={id,name:f.get('name').trim(),enabled:f.has('enabled'),key_ref:f.get('key_ref'),public_key:f.get('public_key'),listen_port:Number(f.get('listen_port')),mtu:Number(f.get('mtu')),addresses:wgSplit(f.get('addresses')),install_routes:f.has('install_routes'),client_endpoint:f.get('client_endpoint').trim(),peers:old?.peers||[]};const i=wgSnapshot.config.tunnels.findIndex(x=>x.id===id);if(i<0)wgSnapshot.config.tunnels.push(t);else wgSnapshot.config.tunnels[i]=t;wgMark();wgRender();finishEditor(e.target);e.target.reset();});

// Validate the network fields only. Client interface addresses can have host bits.
function wgIP(value) {
  if (!value.includes(':')) {
    const octets = value.split('.');
    if (octets.length !== 4 || octets.some(v => !/^(0|[1-9][0-9]{0,2})$/.test(v) || +v > 255)) return null;
    return octets.map(Number);
  }
  if (!/^[a-f0-9:]+$/i.test(value)) return null;
  let text;
  try { text = new URL('http://[' + value + ']/').hostname.slice(1,-1); }
  catch { return null; }
  const [left,right] = text.split('::').map(part => part ? part.split(':') : []);
  const words = right ? [...left,...Array(8-left.length-right.length).fill('0'),...right] : left;
  return words.flatMap(word => [parseInt(word,16) >> 8,parseInt(word,16) & 255]);
}
function wgWithin(ip,network,bits) {
  return ip && ip.length === network.length && ip.every((v,i) =>
    ((v ^ network[i]) >> Math.min(8,Math.max(0,8*(i+1)-bits))) === 0);
}
function wgNetworkHint(text,own) {
  for (const value of wgSplit(text)) {
    const [address,mask,...rest] = value.split('/');
    const ip = wgIP(address);
    if (!ip || rest.length || !/^(0|[1-9][0-9]{0,2})$/.test(mask) || +mask > ip.length*8)
      return '«' + value + '» — укажите IP с длиной префикса, например 10.50.0.2/32.';
    const bits = +mask;
    const network = ip.map((v,i) => v & (255 << Math.min(8,Math.max(0,8*(i+1)-bits))));
    if (network.some((v,i) => v !== ip[i])) {
      const cidr = ip.length === 4 ? network.join('.') : Array.from({length:8},(_,i) =>
        (network[2*i]*256+network[2*i+1]).toString(16)).join(':');
      const host = address + '/' + ip.length*8;
      if (own.some(a => wgWithin(a,network,bits))) return 'Для одного клиента укажите ' + host + '. Указанная сеть включает адрес самого туннеля.';
      return '«' + value + '» — для одного узла укажите ' + host + ', для всей сети — ' + cidr + '/' + bits + '.';
    }
    if (own.some(a => wgWithin(a,network,bits))) return '«' + value + '» включает адрес самого туннеля. Укажите адрес клиента с /32 или /128.';
    if (ip.length === 4 ? ip[0] === 127 || (ip[0] === 169 && ip[1] === 254) || (ip[0] & 240) === 224 :
        ip[0] === 255 || (ip[0] === 254 && (ip[1] & 192) === 128) || (ip.slice(0,15).every(v=>!v) && ip[15] === 1) ||
        (ip.slice(0,10).every(v=>!v) && ip[10] === 255 && ip[11] === 255))
      return '«' + value + '» — укажите обычный адрес или сеть IPv4 либо IPv6.';
  }
  return '';
}
const wgPeerForm = $('wg-peer-form');
function wgValidateNetworks(focus = false,clear = false) {
  const fields = wgPeerForm.elements;
  const tunnel = wgSnapshot?.config.tunnels.find(t => t.id === fields.tunnel_id.value);
  const own = tunnel?.enabled && fields.enabled.checked ? tunnel.addresses.map(a => wgIP(a.split('/')[0])) : [];
  let first;
  for (const [field,id,local] of [[fields.allowed_ips,'wg-allowed-error',own],[fields.client_routes,'wg-routes-error',[]]]) {
    const error = clear ? '' : wgNetworkHint(field.value,local);
    $(id).textContent = error;
    $(id).hidden = !error;
    field.setAttribute('aria-invalid',String(!!error));
    if (error && !first) first = field;
  }
  if (focus && first) first.focus();
  return !first;
}
wgPeerForm.addEventListener('input', () => wgValidateNetworks());
wgPeerForm.addEventListener('reset', () => wgValidateNetworks(false,true));
wgPeerForm.addEventListener('submit',e=>{e.preventDefault();if(!wgSnapshot || !wgValidateNetworks(true))return;const f=new FormData(e.target),t=wgSnapshot.config.tunnels.find(x=>x.id===f.get('tunnel_id'));if(!t)return;
if(e.target.dataset.site){
  if(!t.install_routes)return message('Для Site-to-Site включите установку маршрутов в настройках туннеля.');
  const nets=wgSplit(f.get('allowed_ips'));
  if(!nets.some(s=>{const [ip,bits]=s.split('/');return +bits>0&&+bits<wgIP(ip).length*8;}))return message('Добавьте подсеть за удалённым пиром в AllowedIPs.');
  if(!wgSplit(f.get('client_routes')).length)return message('Укажите локальные сети для обратного маршрута на удалённом шлюзе.');
}
const p={id:f.get('id')||wgID(),name:f.get('name').trim(),enabled:f.has('enabled'),public_key:f.get('public_key').trim(),key_ref:f.get('key_ref')||'',psk_ref:f.get('psk_ref')||'',endpoint:f.get('endpoint').trim(),allowed_ips:wgSplit(f.get('allowed_ips')),keepalive:Number(f.get('keepalive')),client_addresses:wgSplit(f.get('client_addresses')),client_routes:wgSplit(f.get('client_routes')),client_dns:wgSplit(f.get('client_dns'))};for(const other of wgSnapshot.config.tunnels)if(other.id!==t.id)other.peers=other.peers.filter(x=>x.id!==p.id);const i=t.peers.findIndex(x=>x.id===p.id);if(i<0)t.peers.push(p);else t.peers[i]=p;wgMark();wgRender();finishEditor(e.target);e.target.reset();$('wg-psk-label').textContent='PSK не выбран';});
$('wg-peer-form').elements.public_key.addEventListener('input',()=>$('wg-peer-form').elements.key_ref.value='');
for(const[button,form,kind]of [['wg-tunnel-key','wg-tunnel-form','tunnel'],['wg-client-key','wg-peer-form','client'],['wg-psk-key','wg-peer-form','psk']])$(button).addEventListener('click',async()=>{if(wgBusy)return;wgBusy=true;wgButtons();try{const key=await api('/wireguard/keys',{method:'POST',body:JSON.stringify({kind})});const f=$(form);if(kind==='psk'){f.elements.psk_ref.value=key.ref;$('wg-psk-label').textContent='Новый PSK сохранён в агенте';}else{f.elements.key_ref.value=key.ref;f.elements.public_key.value=key.public_key;}message('Ключ создан в зашифрованном хранилище. Сохраните форму в черновик.');}catch(e){message(e.message, true);}finally{wgBusy=false;wgButtons();}});
$('wg-tunnel-reset').addEventListener('click',()=>$('wg-tunnel-form').reset());$('wg-peer-reset').addEventListener('click',()=>{$('wg-peer-form').reset();$('wg-psk-label').textContent='PSK не выбран';});
$('wg-save').addEventListener('click',async()=>{if(!wgSnapshot||wgBusy)return;wgBusy=true;wgButtons();const controls=[...$('page-wireguard').querySelectorAll('input,select,textarea,button')].map(el=>[el,el.disabled]);for(const[el]of controls)el.disabled=true;try{wgSnapshot=await api('/wireguard/config',{method:'PUT',headers:{'If-Match':JSON.stringify(String(wgSnapshot.revision))},body:JSON.stringify(wgSnapshot.config)});wgDirty=false;$('wg-dirty').textContent='Нет несохранённых изменений';wgRender();message('Черновик WireGuard сохранён. Для изменения Linux проверьте и примените его.');}catch(e){message(e.message, true);}finally{for(const[el,d]of controls)if(el.isConnected)el.disabled=d;wgBusy=false;wgButtons();}});
$('wg-plan').addEventListener('click',async()=>{if(!wgSnapshot)return;const version=wgEdit;try{const p=await api('/wireguard/plan',{method:'POST',body:JSON.stringify(wgSnapshot.config)});if(version!==wgEdit)return;$('wg-preview').textContent=[...p.actions,...p.warnings].join('\n');$('wg-preview').hidden=false;}catch(e){message(e.message, true);}});
$('wg-apply').addEventListener('click',async()=>{if(wgDirty||wgBusy||!wgSnapshot)return;const timeout=Number($('wg-timeout').value);if(!Number.isInteger(timeout)||timeout<30||timeout>600){message('Срок подтверждения: 30–600 секунд.');return;}wgBusy=true;wgButtons();try{await api('/wireguard/apply',{method:'POST',body:JSON.stringify({id:crypto.randomUUID(),revision:wgSnapshot.revision,timeout_seconds:timeout})});message('WireGuard применён временно. Проверьте LAN и VPN, затем подтвердите.');}catch(e){message(e.message, true);}finally{wgBusy=false;await wgPoll();await pollChanges();}});
for(const[id,action]of [['wg-confirm','confirm'],['wg-rollback','rollback']])$(id).addEventListener('click',async()=>{const p=wgState?.pending;if(p?.kind!=='wireguard'||wgBusy)return;wgBusy=true;wgButtons();try{await api(`/wireguard/changes/${encodeURIComponent(p.id)}/${action}`,{method:'POST',body:'{}'});message(action==='confirm'?'WireGuard подтверждён.':'Предыдущие туннели и маршруты восстановлены.');}catch(e){message(e.message, true);}finally{wgBusy=false;await wgPoll();await pollChanges();}});
async function wgDownload(t,p){if(wgBusy)return;wgBusy=true;wgButtons();try{const response=await fetch('/api/v1/wireguard/export',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-GFW-CSRF':csrf},body:JSON.stringify({tunnel_id:t,peer_id:p})});if(!response.ok){const e=await response.json();throw new Error(e.error||'Ошибка экспорта');}const url=URL.createObjectURL(await response.blob()),a=document.createElement('a');a.href=url;a.download='gfw-wireguard.conf';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);message('Профиль содержит закрытый ключ. Передавайте и храните его как секрет.');}catch(e){message(e.message, true);}finally{wgBusy=false;wgButtons();}}
function resetWireGuard(){wgDeviceForm.reset();wgSnapshot=null;wgState=null;wgDirty=false;wgBusy=false;$('wg-tunnel-form').reset();$('wg-peer-form').reset();$('wg-dirty').textContent='Нет несохранённых изменений';}
setInterval(()=>{if(!wgBusy)wgPoll();},3000);setInterval(wgCount,1000);

const wgDeviceForm = $('wg-device');
const wgDevice = wgDeviceForm.elements;

// The quick form allocates a single IPv4 host. Skip whole routed ranges,
// including reservations for disabled peers, without walking a large subnet.
function wgFreeAddress(tunnel, tunnels) {
  function range(value, host = false) {
    const [address,mask] = value.split('/');
    const ip = wgIP(address);
    if (ip?.length !== 4 || !(+mask >= 0 && +mask <= 32)) return null;
    const n = ip.reduce((v,byte) => v*256+byte,0);
    const size = host ? 1 : 2**(32-Number(mask));
    const first = Math.floor(n/size)*size;
    return {first,last:first+size-1,size,mask};
  }
  const format = n => [24,16,8,0].map(bits => (n >>> bits) & 255).join('.');
  const used = tunnels.flatMap(t => [
    ...t.addresses.map(a => range(a,true)),
    ...t.peers.flatMap(p => p.allowed_ips.map(a => range(a)))
  ]).filter(Boolean).sort((a,b) => a.first-b.first);
  for (const address of tunnel.addresses) {
    const pool = range(address);
    if (!pool) continue;
    const reserved = pool.size > 2 ? 1 : 0;
    let candidate = pool.first + reserved;
    for (const block of used) {
      if (block.first > candidate) break;
      candidate = Math.max(candidate,block.last + 1);
    }
    if (candidate <= pool.last - reserved) {
      return {address:format(candidate)+'/32', network:format(pool.first)+'/'+pool.mask};
    }
  }
}

function wgDeviceInit() {
  const tunnels = wgSnapshot?.config.tunnels || [];
  const previous = wgDevice.tunnel.value;
  wgDevice.tunnel.replaceChildren(...tunnels.filter(t => t.enabled).map(t => new Option(t.name,t.id)));
  if (tunnels.some(t => t.enabled && t.id === previous)) wgDevice.tunnel.value = previous;
  $('wg-device-tunnel').hidden = wgDevice.tunnel.options.length < 2;
  wgDeviceUpdate();
}

function wgDeviceUpdate() {
  const tunnels = wgSnapshot?.config.tunnels || [];
  const tunnel = tunnels.length ? tunnels.find(t => t.id === wgDevice.tunnel.value) :
    {name:'wg0',enabled:true,addresses:['10.50.0.1/24'],peers:[],listen_port:51820,install_routes:true,mtu:1420};
  const pool = tunnel && wgFreeAddress(tunnel,tunnels.length ? tunnels : [tunnel]);
  const needsServer = !tunnel?.client_endpoint;
  $('wg-device-server').hidden = !needsServer;
  wgDevice.server.required = needsServer;
  wgDevice.server.placeholder = 'vpn.example.org:' + (tunnel?.listen_port || 51820);
  const custom = wgDevice.access.value === 'custom';
  $('wg-device-routes').hidden = !custom;
  wgDevice.routes.required = custom;
  const unavailable = !wgSnapshot ? 'Загрузка конфигурации…' :
    !wgState?.enabled ? 'Для создания ключа нужен агент WireGuard.' :
    wgState.pending ? 'Сначала завершите текущее изменение.' :
    wgDirty ? 'Сначала сохраните изменения на вкладке «Пиры и трафик».' :
    !tunnel ? 'Нет включённых туннелей. Проверьте вкладку «Туннели WireGuard».' :
    !pool ? 'Нет свободного адреса IPv4. Для IPv6 используйте ручную настройку.' :
    tunnel.peers.length >= 256 ? 'Достигнут лимит в 256 устройств.' : '';
  $('wg-device-fields').disabled = wgBusy || !wgSnapshot;
  $('wg-device-save').disabled = !!unavailable;
  $('wg-device-summary').textContent = unavailable || [
    (tunnels.length ? 'Туннель ' : 'Будет создан туннель ') + tunnel.name + ' · ' + tunnel.addresses.join(', ') + ' · UDP ' + tunnel.listen_port,
    'Адрес устройства ' + pool.address + (needsServer ? '' : ' · Сервер ' + tunnel.client_endpoint),
    wgDevice.access.value === 'all' ? 'IPv6 останется вне VPN.' : 'Сеть VPN ' + pool.network
  ].join('\n');
  return unavailable ? null : {tunnel,pool};
}

wgDeviceForm.addEventListener('input', () => {
  $('wg-device-error').textContent = '';
  wgDeviceUpdate();
});
$('wg-advanced').onclick = () => {
  const id = wgSnapshot?.config.tunnels.length ? 'wg-peer-form' : 'wg-tunnel-form';
  $(id + '-manual').click();
};
wgDeviceForm.addEventListener('submit',async event => {
  event.preventDefault();
  if (wgBusy) return;
  const choice = wgDeviceUpdate();
  if (!choice) return;
  const {pool,tunnel} = choice;
  const error = $('wg-device-error');
  const name = wgDevice.device.value.trim();
  if (!name) { error.textContent = 'Укажите название устройства.'; return; }
  const custom = wgDevice.access.value === 'custom' ? wgSplit(wgDevice.routes.value) : [];
  if ((wgDevice.access.value === 'custom' && !custom.length) || custom.some(v => v.includes(':') || v.endsWith('/0')) || custom.length > 127) {
    error.textContent = 'Укажите сети IPv4 без маршрута по умолчанию.'; return;
  }
  const hint = wgNetworkHint(custom.join('\n'),[]);
  if (hint) { error.textContent = hint; return; }
  const routes = wgDevice.access.value === 'all' ? ['0.0.0.0/0'] : [...new Set([pool.network,...custom])];
  let endpoint = tunnel.client_endpoint || wgDevice.server.value.trim();
  if (!endpoint.includes(':')) endpoint += ':' + tunnel.listen_port;
  if (!/^([a-z0-9][a-z0-9.-]*|\[[0-9a-f:]+\]):[1-9]\d{0,4}$/i.test(endpoint) || Number(endpoint.split(':').at(-1)) > 65535) {
    error.textContent = 'Укажите внешний IP или имя сервера и UDP-порт.'; return;
  }
  const base = wgSnapshot;
  const config = structuredClone(base.config);
  const makeKey = kind => api('/wireguard/keys',{method:'POST',body:JSON.stringify({kind})});
  error.textContent = '';
  wgBusy = true;
  wgButtons();
  try {
    let target = config.tunnels.find(t => t.id === tunnel.id);
    if (!target) {
      const key = await makeKey('tunnel');
      if (base !== wgSnapshot) return;
      target = {...tunnel,id:wgID(),public_key:key.public_key,key_ref:key.ref};
      config.tunnels.push(target);
    }
    target.client_endpoint = endpoint;
    const key = await makeKey('client');
    if (base !== wgSnapshot || wgDirty) return;
    target.peers.push({id:wgID(),name,enabled:true,key_ref:key.ref,public_key:key.public_key,psk_ref:'',
      endpoint:'',allowed_ips:[pool.address],keepalive:25,client_addresses:[pool.address],client_routes:routes,client_dns:[]});
    const saved = await api('/wireguard/config',{method:'PUT',headers:{'If-Match':JSON.stringify(String(base.revision))},body:JSON.stringify(config)});
    if (base !== wgSnapshot || wgDirty) return;
    wgSnapshot = saved;
    wgEdit++;
    wgDeviceForm.reset();
    wgRender();
    $('wg-preview').hidden = true;
    if (location.hash === '#wgdevice') location.hash = 'peers';
    message('Устройство сохранено. Проверьте и примените настройки, затем подтвердите их для скачивания профиля.');
  } catch (err) {
    if (base === wgSnapshot) error.textContent = err.message;
  } finally {
    wgBusy = false;
    wgButtons();
    wgRenderList();
  }
});
