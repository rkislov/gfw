'use strict';
let setupInterfaces = [], setupLan = '', setupLoaded = false, setupBusy = false;
const setupIPv4 = value => {
  const match = String(value || '').match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
  if (!match || Number(match[2]) > 30) return null;
  const octets = match[1].split('.').map(Number);
  if (octets.some(part => part > 255)) return null;
  const value32 = octets.reduce((v, part) => (v << 8n) | BigInt(part), 0n);
  const bits = Number(match[2]), mask = bits === 0 ? 0n : (0xffffffffn << BigInt(32 - bits)) & 0xffffffffn;
  const network = value32 & mask, broadcast = network | (0xffffffffn ^ mask);
  const ip = n => [24n,16n,8n,0n].map(shift => Number((n >> shift) & 255n)).join('.');
  return {address:match[1], prefix:bits, cidr:`${ip(network)}/${bits}`, network, broadcast, ip};
};
function setupPickAddress() {
  const iface = setupInterfaces.find(item => item.name === setupLan);
  const addresses = (iface?.addresses || []).map(setupIPv4).filter(Boolean);
  const select = $('setup-lan-address');
  select.replaceChildren(...addresses.map(value => new Option(`${value.address}/${value.prefix}`, `${value.address}/${value.prefix}`)));
  if (addresses.length) { select.value = `${addresses[0].address}/${addresses[0].prefix}`; setupPickSubnet(); }
  else {
    select.replaceChildren(new Option('LAN IPv4 не найден — сначала настройте интерфейс', ''));
    $('setup-network').replaceChildren(new Option('Нет IPv4-подсети', ''));
    $('setup-pool-start').value = ''; $('setup-pool-end').value = '';
  }
}
function setupPickSubnet() {
  const value = setupIPv4($('setup-lan-address').value), select = $('setup-network');
  if (!value) return;
  select.replaceChildren(new Option(value.cidr, value.cidr));
  const hosts = value.broadcast - value.network - 1n;
  const gateway = value.address.split('.').reduce((v, part) => (v << 8n) | BigInt(part), 0n);
  let first = value.network + 1n;
  let last = value.broadcast - 1n;
  if (first === gateway) first++;
  if (last === gateway) last--;
  if (hosts > 200n) { first = value.network + 100n; last = value.network + 200n; }
  if (gateway>=first && gateway<=last) {
    if(gateway-first>last-gateway)last=gateway-1n;
    else first=gateway+1n;
  }
  $('setup-pool-start').value = value.ip(first);
  $('setup-pool-end').value = value.ip(last);
}
async function refreshSetup() {
  if (!isAdmin() || $('app').hidden) return;
  $('setup-status').textContent = 'Считываем интерфейсы и защиту доступа…';
  setupLoaded=false;wizardStep(1);
  try {
    const [interfaces, network] = await Promise.all([api('/interfaces'), api('/network/state')]);
    setupInterfaces = interfaces || []; setupLan = network.lan_interface || '';
    const lan = setupInterfaces.find(item => item.name === setupLan);
    $('setup-lan-info').textContent = lan ? `LAN защищён anti-lockout: ${setupLan}. Текущий адрес управления будет сохранён.` : `Агент не сообщил защищённый LAN (${setupLan || 'не настроен'}). Мастер остановлен во избежание потери доступа.`;
    const active=network.confirmed?.uplink;
    $('setup-method').value='existing';
    $('setup-user').value='';
    $('setup-metric').value='100';
    if(active) {
      $('setup-method').value=active.mode;
      $('setup-user').value=active.user||'';
      $('setup-metric').value=active.metric;
    }
    setupWANChoices(active?.interface);
    $('setup-status').textContent = 'Выберите способ подключения. Проверьте внешний и внутренний интерфейсы перед сохранением.';
    setupPickAddress(); setupLoaded = true;
  } catch (error) { $('setup-status').textContent = `Не удалось загрузить инвентаризацию: ${error.message}`; setupLoaded = false; }
}
function setupWANChoices(selected) {
  const method=$('setup-method').value, existing=method==='existing';
  $('setup-dynamic').hidden=existing;
  $('setup-login').hidden=method!=='pppoe';
  $('setup-adopt').checked=false;
  $('setup-wan-result').textContent='';
  const wans=setupInterfaces.filter(i=>i.name!==setupLan&&!i.loopback&&(existing?
    i.up&&(i.addresses||[]).some(v=>setupIPv4(v)||(!v.includes(':')&&/\/3[12]$/.test(v))):i.name!=='gfwppp0'));
  const opts=wans.map(i=>new Option(i.name+' · '+((i.addresses||[]).join(', ')||'без адреса'),i.name));
  if(!existing||!opts.length) opts.unshift(new Option(wans.length?'Выберите свободный порт':'Нет подходящих интерфейсов',''));
  $('setup-wan').replaceChildren(...opts);
  if(selected&&wans.some(i=>i.name===selected)) $('setup-wan').value=selected;
}
$('setup-method').onchange=()=>setupWANChoices();
$('setup-wan').onchange=()=>{$('setup-adopt').checked=false;$('setup-wan-result').textContent='';};
function setupUplink() {
  const mode=$('setup-method').value;
  return {interface:$('setup-wan').value,mode,metric:Number($('setup-metric').value),user:mode==='pppoe'?$('setup-user').value.trim():''};
}
$('setup-stage').onclick=async()=>{
  const output=$('setup-wan-result');
  if (setupBusy||networkBusy) return;
  const u=setupUplink(),port=setupInterfaces.find(v=>v.name===u.interface);
  if (!setupLoaded||!setupLan||!port||port.loopback||u.interface===setupLan||u.mode==='existing') {output.textContent='Выберите внешний порт.';return;}
  if (networkDirty) {output.textContent='Сохраните изменения сети перед работой с мастером.';return;}
  setupBusy=true;$('setup-stage').disabled=true;
  try {
    const [snap,state]=await Promise.all([api('/network/config'),api('/network/state')]);
    if (state.pending||state.lan_interface!==setupLan) throw new Error('Проверьте LAN и завершите ожидающие изменения.');
    if (snap.revision>Math.max(1,state.confirmed_revision)) throw new Error('Сначала завершите сохранённые изменения сети.');
    const cfg=snap.config, link=cfg.interfaces.find(v=>v.name===port.name);
    if(cfg.uplink) throw new Error('Подключение уже задано. Для его изменения откройте «Подключение WAN».');
    if(!link) {
      if(!($('setup-adopt').checked)) throw new Error('Подтвердите передачу свободного порта под управление GFW.');
      if((port.addresses||[]).some(v=>!v.toLowerCase().startsWith('fe80:'))) throw new Error('На порту уже настроен адрес. Мастер его не заменяет.');
      cfg.interfaces.push({name:port.name,type:'physical',mtu:port.mtu,up:true,addresses:[],members:[],adopt:true});
    }
    cfg.uplink=u;
    const plan=await api('/network/plan',{method:'POST',body:JSON.stringify(cfg)});
    if(!plan.can_apply)throw new Error('Агент не готов применить WAN. Проверьте план сети.');
    if(networkDirty)throw new Error('Сеть изменена. Повторите после сохранения.');
    networkSnapshot=await api('/network/config',{method:'PUT',headers:{'If-Match':JSON.stringify(String(snap.revision))},body:JSON.stringify(cfg)});
    networkRender();networkButtons();
    output.textContent='Черновик WAN сохранён. Проверьте, примените и подтвердите сеть, затем вернитесь к шагу 2.';
  } catch(e) {output.textContent=e.message;}
  finally {setupBusy=false;$('setup-stage').disabled=false;}
};
$('setup-lan-address').addEventListener('change', setupPickSubnet);
function setupRule(id, name, chain, protocol, port, sourceZone, destinationZone = '') {
  return {id, name, chain, family:'ipv4', source:'', destination:'', protocol, destination_port:port, action:'accept', enabled:true, source_zone:sourceZone, ...(destinationZone ? {destination_zone:destinationZone} : {})};
}
$('setup-prepare').addEventListener('click', async () => {
  if (setupBusy) return;
  const output = $('setup-result'); output.replaceChildren(); $('setup-next').hidden = true;
  if (!setupLoaded || !setupLan || !$('setup-wan').value) { output.textContent = 'Нужны активный защищённый LAN и внешний интерфейс WAN.'; return; }
  const lan = setupIPv4($('setup-lan-address').value), subnet = $('setup-network').value;
  if (!lan || !subnet || lan.cidr !== subnet) { output.textContent = 'Выберите корректный IPv4-адрес LAN и подсеть.'; return; }
  const start = $('setup-pool-start').value.trim(), end = $('setup-pool-end').value.trim();
  const upstreams = $('setup-upstreams').value.split(/[\s,]+/).filter(Boolean);
  const dnsEnabled = $('setup-enable-dns').checked;
  const pool = {id:'setup-lan', name:'Домашняя сеть', interface:setupLan, address:lan.address, network:subnet, start, end, gateway:lan.address, dns:dnsEnabled?[lan.address]:upstreams.map(value=>value.replace(/:\d+$/, '')), domain:'', reservations:[]};
  setupBusy = true; $('setup-prepare').disabled = true; $('setup-status').textContent = 'Проверяем настройки и сохраняем черновики…';
  try {
    const [fwSnap, svcSnap] = await Promise.all([api('/config'), api('/services/config')]);
    const cfg = fwSnap.config;
    const lanZone = cfg.zones.find(zone => zone.id === 'lan'), wanZone = cfg.zones.find(zone => zone.id === 'wan');
    if (!lanZone || !wanZone) throw new Error('В конфигурации не найдены стандартные зоны LAN и WAN.');
    const special = new Set(['setup-internet-forward','setup-lan-dns-udp','setup-lan-dns-tcp','setup-lan-dhcp']);
    const existingRules = cfg.rules.filter(rule => !special.has(rule.id));
    if (existingRules.some(rule => rule.enabled)) throw new Error('Найдены активные пользовательские правила. Чтобы мастер не изменил их порядок или смысл, настройте разрешение LAN → WAN вручную в разделе «Межсетевой экран».');
    const u=setupUplink();
    if(u.mode!=='existing'){
      const state=await api('/network/state'), active=state.confirmed?.uplink;
      if(state.pending||!active||active.interface!==u.interface||active.mode!==u.mode||active.metric!==u.metric||(active.user||'')!==u.user)
        throw new Error('Сначала примените и подтвердите выбранное подключение WAN.');
    }
    const iface=u.mode==='pppoe'?'gfwppp0':u.interface;
    cfg.zones = cfg.zones.map(zone => ({...zone, interfaces:(zone.interfaces || []).filter(name => name !== setupLan && name !== iface)}));
    const preparedLAN = cfg.zones.find(zone => zone.id === 'lan'), preparedWAN = cfg.zones.find(zone => zone.id === 'wan');
    preparedLAN.interfaces = [...new Set([...(preparedLAN.interfaces || []), setupLan])];
    preparedWAN.interfaces = [...new Set([...(preparedWAN.interfaces || []), iface])];
    cfg.rules = existingRules.concat([
      setupRule('setup-lan-dhcp','DHCP для LAN','input','udp',67,'lan'),
      ...(dnsEnabled ? [setupRule('setup-lan-dns-udp','DNS UDP для LAN','input','udp',53,'lan'),setupRule('setup-lan-dns-tcp','DNS TCP для LAN','input','tcp',53,'lan')] : []),
      setupRule('setup-internet-forward','Интернет из LAN','forward','any',0,'lan','wan')
    ]);
    cfg.nat = (cfg.nat || []).filter(rule => rule.id !== 'setup-lan-masquerade');
    cfg.nat.push({id:'setup-lan-masquerade',name:'Интернет для LAN',type:'masquerade',enabled:true,source_zone:'lan',destination_zone:'wan',source:subnet,destination:'',protocol:'any',destination_port:0,translated_address:'',translated_port:0,allow_forward:false,hairpin:false});
    const services = svcSnap.config;
    if (services.dns.enabled && (services.dns.interface !== setupLan || services.dns.address !== lan.address || !services.dns.allowed_clients?.includes(subnet))) throw new Error('DNS уже настроен для другой сети. Измените его в разделе DNS отдельно, чтобы мастер не затёр действующую конфигурацию.');
    if ((services.dhcp.pools || []).some(item => item.interface === setupLan && item.id !== pool.id)) throw new Error('Для LAN уже задан пул DHCP. Измените существующий пул в разделе DHCP, чтобы сохранить его параметры.');
    services.dhcp.enabled = true;
    services.dhcp.pools = (services.dhcp.pools || []).filter(item => item.interface !== setupLan && item.id !== pool.id).concat(pool);
    services.dns.enabled = dnsEnabled;
    services.dns.interface = setupLan; services.dns.address = lan.address; services.dns.port ||= 53;
    services.dns.mode ||= 'forward'; services.dns.upstreams = upstreams; services.dns.allowed_clients = [subnet]; services.dns.dnssec = true;
    const [firewallPlan, servicesPlan] = await Promise.all([
      api('/changes/plan',{method:'POST',body:JSON.stringify(cfg)}),
      api('/services/plan',{method:'POST',body:JSON.stringify(services)})
    ]);
    if (firewallPlan.can_apply === false || servicesPlan.can_apply === false) throw new Error('Предпросмотр сообщил, что один из черновиков нельзя применить. Откройте разделы Межсетевой экран и DNS/DHCP для подробностей.');
    const savedServices = await api('/services/config',{method:'PUT',headers:{'If-Match':JSON.stringify(String(svcSnap.revision))},body:JSON.stringify(services)});
    const savedFirewall = await api('/config',{method:'PUT',headers:{'If-Match':JSON.stringify(String(fwSnap.revision))},body:JSON.stringify(cfg)});
    servicesSnapshot = savedServices; servicesDirty = false; servicesRender();
    snapshot = savedFirewall; dirty = false; renderRules();
    $('revision').textContent = savedFirewall.revision;
    for (const warning of [...(firewallPlan.warnings || []), ...(servicesPlan.warnings || [])]) $('setup-result').append(node('p',warning,'text-amber-800'));
    $('setup-next').hidden = false;
    updateSetupProgress();
    servicesButtons();
    $('setup-status').textContent = `Проверьте WAN ${iface} и подключите клиент к LAN ${setupLan}.`;
  } catch (error) { output.textContent = error.message; $('setup-status').textContent = 'Настройка не завершена. Рабочие правила на узле не применялись.'; }
  finally { setupBusy = false; $('setup-prepare').disabled = false; }
});

function updateSetupProgress() {
  const panel = $('setup-next');
  if (panel.hidden) return;
  const steps = [];
  if (dirty || !snapshot || snapshot.revision !== firewallState?.confirmed_revision) steps.push('правила и NAT');
  if (servicesDirty || !servicesSnapshot || servicesSnapshot.revision !== servicesState?.confirmed_revision) steps.push('DNS и DHCP');
  panel.querySelector('p').textContent = steps.length ?
    'Осталось проверить, применить и подтвердить ' + steps.join(', ') + '.' :
    'Правила, NAT, DNS и DHCP подтверждены. Настройка завершена.';
  panel.querySelector('div').hidden = !steps.length;
}

// Moving between steps only updates the preview. The existing final action owns saving.
function wizardStep(step){
  for(const [index,b] of document.querySelectorAll('.wizard-track button').entries()){
    const current=index+1===step;
    $('wizard-'+(index+1)).hidden=!current;
    if(current)b.setAttribute('aria-current','step');else b.removeAttribute('aria-current');
  }
  if(step!==3)return;
  const u=setupUplink(),summary=$('wizard-summary');
  summary.replaceChildren();
  const lan=setupIPv4($('setup-lan-address').value);
  const number=ip=>setupIPv4(ip+'/30') && ip.split('.').reduce((n,x)=>n*256+Number(x),0);
  const start=number($('setup-pool-start').value.trim()),end=number($('setup-pool-end').value.trim());
  const checks=[
    [setupLan && u.interface && u.interface!==setupLan,'LAN и WAN используют разные интерфейсы'],
    [lan && lan.cidr===$('setup-network').value,'Адрес управления соответствует подсети LAN'],
    [lan && start && end && start<=end && start>lan.network && end<lan.broadcast && (number(lan.address)<start || number(lan.address)>end),'Диапазон DHCP внутри LAN и не включает шлюз'],
    [$('setup-upstreams').value.trim(),'Указаны серверы DNS']
  ];
  $('wizard-checks').replaceChildren(...checks.map(([ok,text])=>node('li',(ok?'✓ ':'Проверьте · ')+text,ok?'text-teal-800':'text-red-700')));
  for(const [key,val] of [
    ['Внешний канал',(u.interface||'Не выбран')+' · '+$('setup-method').selectedOptions[0].textContent],
    ['Защищённый LAN',setupLan+' · '+($('setup-lan-address').value||'Нет адреса')],
    ['Диапазон DHCP',$('setup-pool-start').value+' — '+$('setup-pool-end').value],
    ['DNS',$('setup-enable-dns').checked?'Через шлюз':$('setup-upstreams').value.trim().split(/\s+/).join(', ')],
    ['Правила и NAT','LAN → '+(u.mode==='pppoe'?'gfwppp0':u.interface||'WAN')]]){
    summary.append(node('dt',key),node('dd',val));
  }
}
for(const [i,b] of document.querySelectorAll('.wizard-track button').entries()){
  b.onclick=()=>wizardStep(i+1);
  const panel=$('wizard-'+(i+1)),controls=node('div','','ops-tools wizard-controls');
  if(i){
    const prev=node('button','Назад','control');
    prev.type='button';prev.onclick=()=>wizardStep(i);controls.append(prev);
  }
  if(i<2){
    const next=node('button',i===0?'К настройкам LAN →':'Проверить настройки →','control primary');
    next.type='button';next.onclick=()=>wizardStep(i+2);controls.append(next);
  }else controls.append($('setup-prepare'));
  panel.append(controls);
}
