'use strict';
const $ = id => document.getElementById(id);
let csrf = '', snapshot = null, dirty = false, editVersion = 0, firewallState = null, changeBusy = false;
let currentAccount = null;
const isAdmin = () => currentAccount?.role === 'admin';
const canView=key=>isAdmin()||currentAccount?.pages?.includes(key);
const directions = {input:'К устройству',forward:'Транзит через устройство',output:'От устройства',redirect:'Проброс порта (DNAT)'};
let interfaceNames = [];
function revisionLabel(version, state) {
  const active = state?.confirmed_revision;
  if (!version) return 'Загрузка…';
  if (!active) return 'Ревизия №' + version + (state?.enabled ? ' · ещё не применялась' : '');
  if (active === version) return 'Подтверждена ревизия №' + active;
  if (active > version) return 'Подтверждена №' + active + ' · обновите данные';
  return 'Сохранена №' + version + ' · подтверждена №' + active;
}
function canApplyRevision(config, state) {
  return !!config && state?.enabled && !state.pending && config.revision > (state.confirmed_revision || 0);
}
const titles = {
  updates: ['Центр обновлений',''],
  backups: ['Резервные копии',''],
  backupSchedule: ['Расписание копий',''],
  backupHistory: ['История изменений',''],
  users: ['Пользователи и вход', 'Учётные записи, источники паролей и назначения VPN.'],
  adapters:['Сетевые адаптеры','Проверьте расчёт, примените на 90 секунд и подтвердите доступ. Профиль действует до перезагрузки.'],
  accelerators:['Ускорители','Возможности узла и результаты локальных тестов.'],
  tlslog:['Метаданные TLS','Последние сеансы Suricata. Для сбора включите журнал TLS в настройках IDS / IPS.'],
  tlsproxy:['HTTPS-инспекция','Прозрачная проверка по правилам МСЭ и явный прокси для управляемых клиентов.'],
  sysctl: ['Ядро Linux', 'Параметры очередей и conntrack по ресурсам Linux-узла.'],
  portal: ['Личный кабинет', 'Второй фактор и персональные профили VPN.'],
  overview: ['Обзор системы', 'Состояние устройства и последние изменения конфигурации.'],
  setup: ['Мастер подключения', 'Базовая настройка LAN, DHCP, DNS и доступа в интернет.'],
  network: ['Сетевые интерфейсы', 'Порты и IP-адреса управляемого узла.'],
  firewall: ['Правила', ''],
  objects: ['Зоны сети', 'Каждый интерфейс может входить только в одну зону.'],
  flow: ['Ускорение трафика', 'Аудит каждого пакета, настройка flowtable и счётчики ускоренной обработки.'],
  services: ['Сетевые службы', 'Настройка сетевых служб.'],
  dns: ['DNS', 'Разрешение имён, локальные зоны и доменный фид.'],
  dhcp: ['DHCP', 'Выдача адресов и аренды клиентов.'],
  nat: ['NAT и проброс портов', 'Преобразование адресов и публикация внутренних сервисов.'],
  ipsec: ['IPsec / IKEv2', 'Туннели между шлюзами, сертификаты CA и журнал IKE.'],
  openvpn: ['OpenVPN', 'Сервер и клиент, сертификаты, CRL, журналы и экспорт .ovpn.'],
  wireguard: ['WireGuard', 'Туннели, peers и состояние соединений.'],
  pki: ['Сертификаты и ACME', 'Общий центр управления сертификатами GFW.'],
  fess: ['Сайты и WAF', 'Маршруты, сертификаты и правила FESS.'],
  ids: ['Обнаружение угроз', 'Suricata IDS/IPS, состояние и журнал обнаружений.'],
  feed: ['Подписка Security Feed', 'Загрузка IP-адресов, доменов и индикаторов угроз.'],
  traffic: ['Журнал трафика', 'Соединения conntrack и срабатывания правил межсетевого экрана.'],
  xdp: ['Ранняя фильтрация XDP', 'Блокировки по IP/CIDR на входе WAN до обработки межсетевым экраном.'],
  capture: ['Захват пакетов', 'Выберите интерфейс и фильтр, затем скачайте PCAP.'],
  audit: ['Аудит изменений', 'Административные события и отправка в SIEM.']
};
function node(tag, text, classes = '') { const n = document.createElement(tag); n.textContent = text; n.className = classes; return n; }
function message(text, failed = false) {
  const note = document.querySelector('.module-dialog[open] .editor-note');
  const target = note || $('message-text');
  target.setAttribute('role', failed ? 'alert' : 'status');
  (note || $('message')).classList.toggle('notice-error', failed);
  target.textContent = failed ? 'Ошибка · ' + text : text;
  if (note) return;
  $('message').hidden = false;
}
$('dismiss-message').addEventListener('click', () => { $('message').hidden = true; });
$('dismiss-default-password').addEventListener('click', () => { $('default-password-notice').hidden = true; });
function markDirty() { if(snapshot)systemObjects.prune(snapshot.config); dirty = true; syncHitState(); editVersion++; if (typeof renderFeedConsumers === "function") renderFeedConsumers(); $('dirty').textContent = 'Есть несохранённые изменения'; $('preview-section').close(); updateApplyButtons(); }
async function api(path, options = {}) {
  const headers = { 'Content-Type': 'application/json', ...options.headers };
  if (csrf) headers['X-GFW-CSRF'] = csrf;
  const response = await fetch('/api/v1' + path, { ...options, headers, credentials: 'same-origin' });
  let data;
  try { data = await response.json(); } catch { throw new Error('Сервер вернул некорректный ответ'); }
  if (!response.ok) {
    if (response.status === 401 && !path.startsWith('/portal/totp/')) {
      for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
      $('login').hidden = false;
      $('app').hidden = true;
      updates.reset();
      netDiagnostics.reset();
      stopTrafficSearch();
      ntpJournal.page(''); queueMonitor.page('');
      trafficReports.page('');
      tableViews.clear();
      resetSIEM();
      if (typeof resetOverview === 'function') resetOverview();
    }
    throw new Error(data.error || 'Ошибка запроса');
  }
  return data;
}
function page(name) {
  if (!currentAccount || $('app').hidden) return;
  if (!isAdmin() && (!canView(name) || !Object.hasOwn(titles,name))) name = 'portal';
  if (!Object.hasOwn(titles, name) || name === 'portal' && !currentAccount?.personal) name = 'overview';
  if (name === 'services') name = 'dns';
  stopTrafficSearch();
  const view = panelNav.show(name);
  ntpJournal.page(name);
  queueMonitor.page(name);
  trafficReports.page(name);
  pluginsView.page(name);
  proxyView.page(name);
  readinessView.page(name);
  accessView.page(name);
  securityView.page(name);
  serviceMonitor.page(name);
  netDiagnostics.page(view === "netdiag" ? name : "");
  if (view === "updates") void updates.refresh(); else updates.leave();
  if (view === "backups") void backups.refresh();
  for (const el of document.querySelectorAll('.page')) el.hidden = el.id !== 'page-' + view;
  ndpiView.page(name);
  routingUI.page(name);
  if (name === 'wgdevice') wgDeviceInit();
  if (name === 'dns' || name === 'dnsblocks') { dnsBlocks.options(name === 'dns'); void refreshFeed(); }
  if (name === 'dnsblocks') { void dnsBlocks.refresh(); }
  if (name === 'queries' || name === 'leases') $('services-observe').click();
  if (name === 'ovpnlog') void loadOpenVPNLog();
  if (name === 'traffic') {
    void refreshActivity();
    refreshRuleOptions();
    drawTrafficFilters();
    void searchTraffic(1);
  }
  if (name === 'quarantine') {quarantineView.edit();void quarantineView.load();}
  if (name === 'addresses') void addressSources.poll();
  if (name === 'states') void loadConnections();
  if (name === 'firewall') void refreshHits();
  if (name === 'limits') $('limits-refresh').click();
  if (name === 'logsettings') void refreshTraffic();
  if (view === 'nat' && snapshot) renderNAT();
  if (name === 'fess' && typeof refreshFESS === 'function') void refreshFESS();
  if (name === 'vrrp') void networkPoll();
  if (name === 'ntp') void refreshClock();
  if (name === 'setup' && typeof refreshSetup === 'function') void refreshSetup();
  if (view === 'ids' && typeof refreshIDS === 'function') void refreshIDS();
  if (view === 'flow' && typeof refreshFlow === 'function') void refreshFlow();
  if (name === 'xdp' && typeof refreshXDP === 'function') void refreshXDP();
  if (view === 'capture' && typeof refreshCapture === 'function') void refreshCapture(true);

  if (name === 'feed' && typeof refreshFeed === 'function') void refreshFeed();
  if (name === 'portal') void refreshPortal();
  if (name === 'audit') { void refreshSIEM(); void refreshAudit(); }
  if (name === 'users') void refreshIdentityUsers();
  performanceView.page(name);
  if (name === 'sysctl') void refreshSysctl();
  if (view === 'ipsec' && typeof refreshIPsec === 'function') void refreshIPsec().then(() => {
    if (location.hash === '#ikelog') $('ipsec-logs').click();
  });
  if (name === 'idslog') $('ids-logs').click();
  $('page-title').textContent = titles[name][0]; $('page-description').textContent = titles[name][1];
  if (typeof syncOverview === 'function') syncOverview();
}
window.addEventListener('hashchange', () => page(location.hash.slice(1)));

function vpnDisconnectButton(protocol, profileID, sessionID, user, reload) {
  const button = node('button', 'Отключить сеанс', 'text-sm text-red-700 disabled:opacity-40');
  button.type = 'button';
  button.setAttribute('aria-label', `Отключить сеанс ${user} #${sessionID}`);
  button.addEventListener('click', async () => {
    if (!window.confirm(`Завершить сеанс ${user} #${sessionID}? При сохранённом доступе клиент сможет подключиться снова.`)) return;
    button.disabled = true;
    try {
      await api(`/vpn/${protocol}/disconnect`, {
        method: 'POST', body: JSON.stringify({ profile_id: profileID, session_id: sessionID, user })
      });
      message(`Сеанс ${user} завершён.`);
    } catch (err) {
      message(err.message, true);
    } finally {
      await reload();
      button.disabled = false;
    }
  });
  return button;
}

function renderRules() {
  refreshRuleOptions();
  drawTrafficFilters();
  if (typeof renderFlowDraft === 'function') renderFlowDraft();
  if (typeof renderFeedConsumers === "function") renderFeedConsumers();
  if (typeof renderPolicyObjects === "function") renderPolicyObjects();
  renderRuleTable();
  ndpiView.rules();
  updateApplyButtons();
}
const siemForm = $('siem-form');
let siemRevision = 0;
let siemDirty = false;

function resetSIEM() {
  serviceMonitor.reset();
  siemRevision = 0;
  siemDirty = false;
  siemForm.reset();
  $('siem-test').disabled = true;
  $('siem-traffic-status').textContent = '';
}

function siemTransport() {
  siemForm.elements.ca_pem.disabled = siemForm.elements.transport.value !== 'tls';
}

async function refreshSIEM() {
  const status = $('siem-status');
  const account = currentAccount;
  try {
    const cfg = await api('/siem');
    if (account !== currentAccount || $('app').hidden) return;
    if (!siemDirty) {
      siemRevision = cfg.revision;
      siemForm.elements.address.value = cfg.address;
      siemForm.elements.transport.value = cfg.transport;
      siemForm.elements.ca_pem.value = cfg.ca_pem;
      siemForm.elements.enabled.checked = cfg.enabled;
      const filter = cfg.traffic || {};
      for (const source of ['conntrack', 'nflog']) {
        for (const checkbox of siemForm.querySelectorAll(`[name="${source}"]`)) {
          checkbox.checked = (filter[source] || []).includes(checkbox.value);
        }
      }
      siemForm.elements.traffic_ip.value = filter.ip || '';
      siemForm.elements.traffic_port.value = filter.port || '';
      siemForm.elements.traffic_protocol.value = filter.protocol ?? '';
      siemForm.elements.traffic_rule.value = filter.rule || '';
      siemForm.elements.traffic_direction.value = filter.direction || '';
      siemTransport();
    }
    $('siem-test').disabled = !cfg.address || siemDirty;
    status.textContent = cfg.delivery_error ? `Доставка ожидает повтора. ${cfg.delivery_error}`
      : cfg.enabled ? cfg.last_sent ? `Последняя отправка · ${new Date(cfg.last_sent).toLocaleString('ru-RU')}` : 'Ожидает первой отправки.'
        : 'Отправка выключена.';
    const traffic = cfg.traffic_stats;
    $('siem-traffic-status').textContent = traffic
      ? [`Трафик в очереди SIEM · ${traffic.queued}`, `Вытеснено · ${traffic.evicted}`,
        traffic.last_sent && `Последняя отправка трафика · ${new Date(traffic.last_sent).toLocaleString('ru-RU')}`,
        cfg.traffic_error && `Доставка ожидает повтора · ${cfg.traffic_error}`, cfg.traffic_queue_error].filter(Boolean).join('. ')
      : '';
  } catch (err) {
    status.textContent = err.message;
  }
}

siemForm.addEventListener('input', () => {
  siemDirty = true;
  $('siem-test').disabled = true;
  siemTransport();
});
siemForm.addEventListener('submit', async event => {
  event.preventDefault();
  if (!siemRevision) return;
  const submit = event.submitter;
  submit.disabled = true;
  const { address, transport, ca_pem, enabled, traffic_ip, traffic_port, traffic_protocol, traffic_rule, traffic_direction } = siemForm.elements;
  const form = new FormData(siemForm);
  try {
    await api('/siem', { method: 'PUT', body: JSON.stringify({
      revision: siemRevision, enabled: enabled.checked, address: address.value,
      transport: transport.value, ca_pem: ca_pem.disabled ? '' : ca_pem.value,
      traffic: {
        conntrack: form.getAll('conntrack'), nflog: form.getAll('nflog'),
        ip: traffic_ip.value.trim(), port: Number(traffic_port.value),
        protocol: traffic_protocol.value === '' ? null : Number(traffic_protocol.value),
        rule: traffic_rule.value.trim(), direction: traffic_direction.value
      }
    }) });
    siemDirty = false;
    await refreshSIEM();
    message('Настройки SIEM сохранены.');
  } catch (err) {
    message(err.message, true);
  } finally {
    submit.disabled = false;
  }
});
$('siem-test').addEventListener('click', async event => {
  const button = event.currentTarget;
  button.disabled = true;
  try {
    await api('/siem/test', { method: 'POST' });
    message('Тестовое CEF-событие отправлено. Проверьте приём в SIEM.');
  } catch (err) {
    message(err.message, true);
  } finally {
    button.disabled = siemDirty;
  }
});

function renderAudit(audit) {
  const auditRows = audit.map(event => {
    const row = node('div', '', 'flex flex-wrap justify-between gap-3 p-4 text-sm');
    const disconnect = /^vpn\.disconnect\.(openvpn|ipsec)\.(request|success|failed):([a-f0-9]+):(\d+):(.+)$/.exec(event.action);
    let action = event.action === 'policy.draft.save' ? 'Сохранён черновик' : event.action;
    if (disconnect) {
      const [, protocol, result, profile, id, user] = disconnect;
      const labels = {request: 'Запрошено отключение', success: 'Сеанс отключён', failed: 'Отключение не подтверждено'};
      action = `${labels[result]} · ${protocol === 'openvpn' ? 'OpenVPN' : 'IPsec'} · ${user} · #${id} · профиль ${profile}`;
    }
    if (event.action.startsWith('connections.delete.')) {
      const [outcome, id] = event.action.slice('connections.delete.'.length).split(':');
      const labels = {deleted: 'удалено', missing: 'уже отсутствует', protected: 'защищено', failed: 'ошибок'};
      const parts = outcome.split('.');
      action = parts[0] === 'request' ? 'Запрошен сброс состояния conntrack' : 'Результат группы сброса conntrack';
      for (const count of parts.slice(1)) {
        const [key, value] = count.split('-');
        action += ' · ' + (labels[key] || key) + ' ' + value;
      }
      if (parts[0] === 'failed') action += ' · Операция завершилась с ошибкой';
      action += ' · ID ' + id;
    }
    if (event.action.startsWith('policy.schedule.')) {
      const [state, ruleID] = event.action.slice('policy.schedule.'.length).split(':');
      action = 'Расписание правила ' + ruleID + ' · ' + ({active:'Правило действует',inactive:'Правило не действует','reset-request':'Запрошен сброс состояний','reset-completed':'Сброс состояний завершён'}[state] || state);
    }
    row.append(
      node('span', event.revision ? `${action} · ревизия ${event.revision}` : action, 'font-medium'),
      node('span', `${event.actor} · ${new Date(event.at).toLocaleString('ru-RU')}`, 'text-slate-500 text-xs')
    );
    return row;
  });
  if (!auditRows.length) auditRows.push(node('p', 'Изменений конфигурации ещё нет.', 'p-5 text-sm text-slate-500'));
  $('audit').replaceChildren(...auditRows);
  $('overview-audit').replaceChildren(...auditRows.slice(0, 4).map(row => row.cloneNode(true)));
}

async function refreshAudit() {
  try {
    renderAudit(await api('/audit'));
  } catch (err) {
    message(err.message, true);
  }
}

async function refresh(initial=false) {
  $('message').hidden = true;
  if(initial!==true){
    if (!$('page-ntplog').hidden) return ntpJournal.refresh();
    if (!$('page-proxy').hidden) return proxyView.reload();
    if (!$('page-plugins').hidden) return pluginsView.page('plugins');
    if (!$('page-security').hidden) return securityView.page('security');
    if (!$('page-access').hidden) return accessView.page('access');
    if (!$('page-readiness').hidden) return readinessView.page('readiness');
    if (!$('page-journal').hidden) return accessView.page('journal');
    if (!$('page-analytics').hidden) return trafficReports.page('analytics');
  }
  if (!isAdmin()) return !$('page-traffic').hidden?searchTraffic():refreshPortal();
  if (!$('page-updates').hidden) void updates.refresh();
  if (!$('page-backups').hidden) void backups.refresh();
  if (location.hash === '#portal' && currentAccount.personal) void refreshPortal();
  if (location.hash === '#ntp') void refreshClock();
  if (location.hash === '#states') void loadConnections();
  if (location.hash === '#ndpi' && initial!==true) ndpiView.page('ndpi');
  if (location.hash === '#quarantine') {quarantineView.edit();void quarantineView.load();}
  if (location.hash === '#limits') $('limits-refresh').click();
  if (location.hash === '#users') void refreshIdentityUsers();
  if (location.hash === '#sysctl') void refreshSysctl();
  if (location.hash === '#flow' && typeof refreshFlow === 'function') void refreshFlow();
  if (location.hash === '#xdp' && typeof refreshXDP === 'function') void refreshXDP();
  if (!$('page-capture').hidden && typeof refreshCapture === 'function') void refreshCapture(true);
  if (location.hash === '#logsettings') void refreshTraffic();
  if (location.hash === '#traffic' && !trafficSearchForm.elements.q.value) void searchTraffic();
  if (!$('page-ids').hidden && typeof refreshIDS === 'function') void refreshIDS();
  if (['#feed','#dns','#dnsblocks'].includes(location.hash)) void refreshFeed();
  if (location.hash === '#dnsblocks') void dnsBlocks.refresh();
  if (typeof refreshIPsec === 'function') void refreshIPsec();
  const account = currentAccount;
  const [status, links, audit, config] = await Promise.all([api('/status'), api('/interfaces').catch(e => { message(e.message, true); return null; }), api('/audit'), dirty ? Promise.resolve(snapshot) : api('/config'),systemObjects.load()]);
  if (account !== currentAccount || $('app').hidden) return;
  if (!dirty && !savingPolicy && (!snapshot || snapshot.revision <= config.revision)) snapshot = config;
  $('platform').textContent = status.os + ' / ' + status.arch;
  $('gfw-version').textContent = status.version;
  $('revision').textContent = snapshot.revision;
  $('interface-count').textContent = links === null ? 'Недоступно' : links.length;
  $('inventory-source').textContent = status.inventory_source === 'agent' ? 'Источник: локальный gfw-agent через Unix-сокет.' : 'Источник: интерфейсы компьютера, на котором запущен gfwd.';
  interfaceNames = (links || []).map(link => link.name);
  $('vpn-local-ip').replaceChildren(...(links || []).filter(l => l.up && !l.loopback).flatMap(l =>
    l.addresses.filter(a => !a.includes(':')).map(a => new Option(l.name,a.split('/')[0]))));
  $('interfaces').replaceChildren();
  for (const link of links || []) {
    const tr = node('tr', '');
    const addresses = node('td', '', 'p-4 text-xs font-mono'); for (const address of link.addresses) addresses.append(node('div', address, 'mb-1'));
    tr.append(node('td', link.name + (link.loopback ? ' · loopback' : ''), 'p-4 font-medium'), node('td', link.up ? 'UP' : 'DOWN', 'p-4 text-xs ' + (link.up ? 'text-teal-700' : 'text-slate-400')), addresses, node('td', link.mtu, 'p-4 text-slate-500'), node('td', link.mac || '—', 'p-4 font-mono text-xs text-slate-500')); $('interfaces').append(tr);
  }
  if (links === null) { const tr = node('tr', ''); const td = node('td', 'Инвентаризация недоступна. Проверьте подключение к агенту.', 'p-5 text-red-700'); td.colSpan = 5; tr.append(td); $('interfaces').append(tr); }
  renderAudit(audit);
  renderRules();
  await pollChanges();
  if (!$('page-firewall').hidden) void refreshHits();
  if (location.hash === '#traffic' && trafficSearchForm.elements.q.value) void searchTraffic(1);
  if (typeof refreshNetwork === "function") await refreshNetwork();
  if (typeof refreshServices === "function") await refreshServices();
 if (typeof refreshPKI === "function") await refreshPKI();
 if (typeof refreshWireGuard === "function") await refreshWireGuard();
 if (typeof refreshOpenVPN === "function") await refreshOpenVPN();
}
async function enter() {
  const me = await api('/auth/me');
  csrf = me.csrf;
  if (currentAccount?.user !== me.user || currentAccount?.role !== me.role) {
    snapshot = null;
    dirty = false;
    editVersion++;
    firewallState = null;
  }
  currentAccount = me;
  resetRuleTable();
  $('setup-next').hidden = true;
  $('setup-result').replaceChildren();
  $('default-password-notice').hidden = !me.default_password;
  $('current-account').textContent = me.user;
  $('platform').textContent = isAdmin() ? 'GFW' : 'Личный кабинет';
  panelNav.start(me);
  backups.start();
  updates.start();
  $('login').hidden = true;
  $('app').hidden = false;
  page(location.hash.slice(1));
  if (isAdmin()) await refresh(true);
}
$('login-form').addEventListener('submit', async e => {
  e.preventDefault(); const button = e.submitter || e.currentTarget.querySelector('button'); button.disabled = true; $('login-error').textContent = '';
  try { await api('/auth/login', { method: 'POST', body: JSON.stringify({ token: $('token').value }) }); $('token').value = ''; await enter(); }
  catch (err) { $('login-error').textContent = err.message; }
  finally { button.disabled = false; }
});
$('refresh').addEventListener('click', async e => { e.currentTarget.disabled = true; try { if (!$('page-netdiag').hidden) await netDiagnostics.refresh(); else await refresh(); } catch (err) { message(err.message, true); } finally { $('refresh').disabled = false; } });
$('logout').addEventListener('click', async () => { try { await api('/auth/logout', { method: 'POST', body: '{}' }); csrf = ''; currentAccount = null; tableViews.clear(); ntpJournal.page(''); queueMonitor.page(''); trafficReports.page(''); netDiagnostics.reset(); backups.reset(); updates.reset(); resetSIEM(); if (typeof resetOverview === 'function') resetOverview(); $('message').hidden = true; resetPortal(); if (typeof resetFlow === 'function') resetFlow(); if (typeof resetXDP === 'function') resetXDP(); if (typeof resetCapture === 'function') resetCapture(); if (typeof resetTraffic === 'function') resetTraffic(); if(typeof resetLimits==='function')resetLimits(); if (typeof resetFeed === 'function') resetFeed(); if (typeof resetIDS === 'function') resetIDS(); if (typeof resetFESS === 'function') resetFESS(); snapshot = null; dirty = false; resetHits(); if (typeof resetNetwork === 'function') resetNetwork(); if (typeof resetServices === 'function') resetServices(); if (typeof resetPKI === 'function') resetPKI(); if (typeof resetWireGuard === 'function') resetWireGuard(); if (typeof resetOpenVPN === 'function') resetOpenVPN(); $('dirty').textContent = 'Нет несохранённых изменений'; $('login').hidden = false; $('app').hidden = true; } catch (err) { message(err.message, true); } });
$('rule-form').addEventListener('submit', async e => {
  e.preventDefault(); const f = new FormData(e.target);
  const rule = Object.fromEntries(f); rule.id = rule.id || crypto.randomUUID(); rule.source = rule.source || ''; rule.destination = rule.destination || ''; rule.protocol = rule.service ? 'any' : (rule.protocol || 'any'); rule.destination_port = rule.service ? 0 : Number(rule.destination_port || 0);
  if (!rule.gateway) delete rule.gateway;
  if (!rule.access_group) delete rule.access_group;
  rule.fast_path = rule.flow_policy === 'fast';
  rule.log_required = rule.flow_policy === 'required';
  delete rule.flow_policy;
  if (!rule.log_mode) delete rule.log_mode;
  try {
    readRuleAddresses(rule,e.target);
    readInspection(rule);
    if ($('l7-on').checked) rule.l7=layer7.read();
    rule.groups = parseGroups(rule.groups);
    rule.separator = rule.separator.trim();
    rule.schedule = readRuleSchedule(e.target);
    checkRuleSchedule(rule,rule.schedule);
    if (rule.https && (rule.schedule || readRuleLimits(e.target))) throw new Error('Для HTTPS отключите расписание и лимиты этого правила.');
    if (!await systemObjects.resolve(rule)) return;
  } catch (error) {
    $('rule-error').textContent = error.message;
    $('rule-error').scrollIntoView({block:'center'});
    return;
  }
 rule.limits=readRuleLimits(e.target);
 for (const key of Object.keys(rule)) if (key.startsWith("limits_")) delete rule[key];
  for (const key of Object.keys(rule)) if (key.startsWith("schedule_")) delete rule[key];
  const existing = snapshot.config.rules.findIndex(r => r.id === rule.id);
  rule.enabled = $('rule-enabled').checked;
  if (existing >= 0) snapshot.config.rules[existing] = rule;
  else snapshot.config.rules.push(rule);
  $('rule-editor').close();
  markDirty();
  renderRules();
  revealRule(rule.id);
});
let savingPolicy = false;
$('save').addEventListener('click', async () => {
  if (!snapshot || savingPolicy || !dirty) return;
  savingPolicy = true;
  updateApplyButtons();
  const version = editVersion, account = currentAccount;
  try {
    const saved = await api('/config', {method:'PUT', headers:{'If-Match': JSON.stringify(String(snapshot.revision))}, body:JSON.stringify(snapshot.config)});
    if (account !== currentAccount) return;
    if (version === editVersion) {
      snapshot = saved;
      dirty = false;
      renderRules();
    } else snapshot.revision = saved.revision;
    $('revision').textContent = saved.revision;
    if (dirty) message('Сохранена предыдущая версия. В браузере есть более новые изменения.');
  }
  catch (err) { message(err.message + (err.message.includes('ревизия') ? ' Черновик оставлен в браузере; скопируйте предпросмотр перед перезагрузкой.' : '')); }
  finally { savingPolicy = false; updateApplyButtons(); }
});
$('preview').addEventListener('click', async () => {
  const version = editVersion, account = currentAccount;
  try { const plan = await api('/changes/plan', { method: 'POST', body: JSON.stringify(snapshot.config) }); if (version !== editVersion || currentAccount !== account || $('app').hidden || $('policy-bar').hidden) return; $('nftables').textContent = [plan.nftables, plan.flow_nftables].filter(Boolean).join('\n'); $('warnings').replaceChildren(...plan.warnings.map(x => node('li', x))); $('plan-result').textContent = plan.kernel_validated ? 'Проверка nftables пройдена.' : 'Предпросмотр без проверки ядром Linux.';
    $('preview-section').showModal(); }
  catch (err) { message(err.message, true); }
});
window.addEventListener('beforeunload', e => { if (dirty || (typeof networkDirty !== 'undefined' && networkDirty)) { e.preventDefault(); e.returnValue = ''; } });
window.addEventListener('DOMContentLoaded', () => enter().catch(err => { if (!$('app').hidden) message(err.message, true); }));

const changeLabels = {applying: 'Применение', pending: 'Ожидается подтверждение', confirmed: 'Подтверждено', rolled_back: 'Выполнен откат', rolling_back: 'Выполняется откат', rollback_failed: 'Ошибка отката — агент повторяет попытку'};
function updateApplyButtons() {
  const ready = !!snapshot && isAdmin();
  $('save').disabled = !ready || !dirty || savingPolicy || changeBusy;
  $('preview').disabled = !ready || savingPolicy;
  $('apply').disabled = !ready || savingPolicy || changeBusy || dirty || !canApplyRevision(snapshot, firewallState);
  $('policy-reload').disabled = !ready || savingPolicy || changeBusy || dirty || !firewallState?.enabled ||
    !!firewallState.pending || snapshot.revision !== firewallState.confirmed_revision;
  panelNav.updatePolicy();
  $('confirm-change').disabled = changeBusy || ['network','services','wireguard','openvpn','ipsec','ids','xdp'].includes(firewallState?.pending?.kind) || firewallState?.pending?.status !== 'pending';
  $('rollback-change').disabled = changeBusy || !firewallState?.pending;
}
function updateCountdown() {
  const p = firewallState?.pending;
  if (!p) return;
  const seconds = Math.max(0, Math.ceil((Date.parse(p.deadline) - Date.now()) / 1000));
  $('countdown').textContent = p.status === 'pending' ? (seconds > 0 ? `До автоматического отката: ${seconds} сек.` : 'Срок истёк. Ожидается результат отката от агента.') : (changeLabels[p.status] || p.status);
  if (seconds === 0) $('confirm-change').disabled = true;
}
function renderChanges(state) {
  firewallState = state;
  ndpiView.status();
  syncHitState();
  updateSetupProgress();
  if (snapshot) renderSystemRules();
  if (typeof renderFeedConsumers === "function") renderFeedConsumers();
  $('device-mode').textContent = state.enabled ? 'Агент подключён' : 'Предпросмотр';
  $('device-mode-detail').textContent = state.enabled ? `Подтверждённая ревизия: ${state.confirmed_revision || 'ещё нет'}` : 'Применение на этом узле отключено';
  $('apply-status').textContent = state.enabled ? revisionLabel(snapshot?.revision, state) : 'Нужен Linux-агент с включённым управлением nftables. Локальный предпросмотр доступен.';
  $('anti-lockout').textContent = state.enabled ? `Системное правило anti-lockout: доступ к панели через ${state.safety.lan_interface}, TCP ${state.safety.management_port}. Защищены запросы и ответы; пользовательские правила его не отменяют.` : '';
  $('pending-change').hidden = !state.pending || !isAdmin() || (state.pending.kind && state.pending.kind !== 'firewall');
  $('confirm-change').hidden = ['network','services','wireguard','openvpn','ipsec','ids','xdp'].includes(state.pending?.kind);
  $('rollback-change').hidden = ['network','services','wireguard','openvpn','ipsec','ids','xdp'].includes(state.pending?.kind);
  if (state.pending) $('pending-description').textContent = `${state.pending.kind === "xdp" ? "Изменение XDP — откройте «Ранняя фильтрация XDP». " : state.pending.kind === "ids" ? "Изменение IDS/IPS — откройте «Обнаружение угроз». " : state.pending.kind === "ipsec" ? "Изменение IPsec — откройте VPN → IPsec. " : state.pending.kind === "openvpn" ? "Изменение OpenVPN — откройте OpenVPN. " : state.pending.kind === "wireguard" ? "Изменение VPN — откройте WireGuard. " : state.pending.kind === "services" ? "Изменение DNS/DHCP — откройте раздел сервисов. " : state.pending.kind === "network" ? "Изменение сети — откройте раздел интерфейсов. " : ""}${changeLabels[state.pending.status] || state.pending.status} · ревизия ${state.pending.revision} · ${state.pending.id}${state.pending.error ? ' · ' + state.pending.error : ''}`;
  $('change-history').replaceChildren(...(state.history || []).filter(r => !r.kind || r.kind === 'firewall').slice(-5).reverse().map(r => node('p', `${changeLabels[r.status] || r.status} · ревизия ${r.revision} · ${new Date(r.created_at).toLocaleString('ru-RU')}${r.error ? ' · ' + r.error : ''}`)));
  if (!$('change-history').childElementCount) $('change-history').textContent = 'Политика ещё не применялась.';
  updateApplyButtons(); updateCountdown();
}
let policyPoll = 0;
async function pollChanges() {
  if (!isAdmin() || $('app').hidden) return;
  const account = currentAccount, request = ++policyPoll;
  const outdated = () => request !== policyPoll || account !== currentAccount || $('app').hidden;
  try {
    const state = await api('/changes/state');
    if (outdated()) return;
    if (snapshot && !dirty && !savingPolicy && !$("address-editor").open && state.confirmed_revision > snapshot.revision) {
      const version = editVersion;
      const config = await api('/config');
      if (outdated()) return;
      if (snapshot && !dirty && !savingPolicy && !$("address-editor").open && version === editVersion && config.revision >= snapshot.revision) {
        snapshot = config;
        $('revision').textContent = config.revision;
        renderRules();
      }
    }
    renderChanges(state);
    renderScheduleStates(state);
  }
  catch (err) { if (outdated()) return; firewallState = null; ndpiView.status(); syncHitState(); if (typeof renderFeedConsumers === "function") renderFeedConsumers(); updateApplyButtons(); $('apply-status').textContent = err.message + '. Если изменение уже применено, таймер отката продолжает работать в агенте.'; $('countdown').textContent = 'Нет связи с агентом. Состояние правил не подтверждено.'; }
}
$('apply').onclick = () => applyPolicy(false);
$('policy-reload').onclick = () => applyPolicy(true);
async function applyPolicy(reload) {
  if (changeBusy || savingPolicy || !isAdmin() || !snapshot || !firewallState?.enabled || firewallState.pending) return;
  if (reload) {
    if (dirty || snapshot.revision !== firewallState.confirmed_revision) return;
    if (!confirm('Повторно загрузить действующую политику №' + snapshot.revision + '? Потребуется подтверждение доступа.')) return;
  } else if (!canApplyRevision(snapshot, firewallState)) return;
  const timeout = Number($('confirm-timeout').value);
  if (!Number.isInteger(timeout) || timeout < 30 || timeout > 600) { message('Укажите время подтверждения от 30 до 600 секунд.'); return; }
  if (dirty) { message('Сначала сохраните черновик.'); return; }
  ++policyPoll; changeBusy = true; updateApplyButtons();
  try { await api('/changes/apply', {method: 'POST', body: JSON.stringify({id: crypto.randomUUID(), revision: snapshot.revision, timeout_seconds: timeout})}); $('message').hidden = true; }
  catch (err) { message(err.message, true); }
  finally { changeBusy = false; await pollChanges(); }
}
for (const [button, action] of [['confirm-change', 'confirm'], ['rollback-change', 'rollback']]) {
  $(button).addEventListener('click', async () => {
    const id = firewallState?.pending?.id; if (!id) return;
    ++policyPoll; changeBusy = true; updateApplyButtons();
    try { await api(`/changes/${encodeURIComponent(id)}/${action}`, {method: 'POST', body: '{}'}); message(action === 'confirm' ? 'Правила подтверждены и будут восстановлены после перезагрузки Linux.' : 'Предыдущие правила восстановлены.'); }
    catch (err) { message(err.message, true); }
    finally { changeBusy = false; await pollChanges(); }
  });
}
setInterval(() => {
  if (!changeBusy) pollChanges();
  if (isAdmin() && !$('app').hidden && location.hash === '#audit') void refreshSIEM();
}, 3000);
setInterval(updateCountdown, 1000);
