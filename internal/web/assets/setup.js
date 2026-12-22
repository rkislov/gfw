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
  $('setup-pool-start').value = value.ip(first);
  $('setup-pool-end').value = value.ip(last);
}
async function refreshSetup() {
  if (!isAdmin() || $('app').hidden) return;
  $('setup-status').textContent = 'Считываем интерфейсы и защиту доступа…';
  try {
    const [interfaces, network] = await Promise.all([api('/interfaces'), api('/network/state')]);
    setupInterfaces = interfaces || []; setupLan = network.lan_interface || '';
    const lan = setupInterfaces.find(item => item.name === setupLan);
    $('setup-lan-info').textContent = lan ? `LAN защищён anti-lockout: ${setupLan}. Текущий адрес управления будет сохранён.` : `Агент не сообщил защищённый LAN (${setupLan || 'не настроен'}). Мастер остановлен во избежание потери доступа.`;
    const wans = setupInterfaces.filter(item => item.name !== setupLan && !item.loopback && item.up && (item.addresses || []).some(address => setupIPv4(address) || String(address).includes(':')));
    $('setup-wan').replaceChildren(...wans.map(item => new Option(`${item.name} · ${item.addresses.join(', ')}`, item.name)));
    if (!wans.length) $('setup-status').textContent = 'Не найден активный интерфейс WAN с IP-адресом. Сначала подключите uplink и настройте его в ОС.';
    else $('setup-status').textContent = `Обнаружено интерфейсов: ${setupInterfaces.length}. Выберите внешний канал, уже подключённый к интернету.`;
    setupPickAddress(); setupLoaded = true;
  } catch (error) { $('setup-status').textContent = `Не удалось загрузить инвентаризацию: ${error.message}`; setupLoaded = false; }
}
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
    const iface = $('setup-wan').value;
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
