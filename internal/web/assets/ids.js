'use strict';
let idsDraft = null, idsState = null, idsDirty = false, idsBusy = false;
let idsAlertsBefore = 0, idsAlertsBusy = false, idsSession = 0;
function showFileActivity(target, state) {
  const box = $(target), runtime = state?.runtime, count = runtime?.file_activity;
  const online = runtime?.running && runtime.file_ioc_snapshot;
  const paused = runtime?.mode === 'ips' && !state?.ips_hooked;
  const status = !runtime ? 'Нет данных' : !online ? 'Выключена' : paused ? 'Нет перехвата IPS' :
    runtime.mode === 'ips' ? 'IPS' : 'IDS';
  const heading = node('div','','ioc-caption');
  const link = node('a','Файлы HTTP','text-link');
  link.href = target === 'ids-file-activity' ? '#idspolicy' : '#ioclog';
  const badge = node('span',status + (online ? ' · ' + [...(runtime.interfaces || []),...(runtime.passive || [])].join(', ') : ''),'wan-badge');
  badge.classList.toggle('healthy',Boolean(online && !paused));
  heading.append(link,badge);
  box.replaceChildren(heading);
  if (!online || !count) {
    box.append(node('p',!runtime ? 'Состояние Suricata недоступно.' : !online ?
      'Проверка файлов по IOC не активна.' : 'Счётчики файлов недоступны на этом агенте.','wan-hint'));
    return;
  }
  const metrics = node('dl','','ioc-counts');
  for (const [label,value] of [['Хешей в работе',count.hashes],['Файлов с хешем',count.hashed],
    ['Без полного хеша',count.incomplete],['Срабатываний',count.alerts]]) {
    const cell = node('div');
    cell.append(node('dt',label),node('dd',value.toLocaleString('ru-RU')));
    metrics.append(cell);
  }
  const date = t => new Date(t*1000).toLocaleString('ru-RU');
  const note = ['С запуска ' + date(count.started)];
  if (count.last_file) note.push('Последний файл с хешем ' + date(count.last_file));
  if (count.last_alert) note.push('Срабатывание ' + date(count.last_alert));
  if (runtime.dropped_events) note.push('Пропуски событий Suricata · ' + runtime.dropped_events);
  const times = node('div','','ioc-times wan-hint');
  times.append(...note.map(text => node('span',text)));
  box.append(metrics,times);
}
let alertRequest = 0;
const idsForm = $('ids-form');
let idsFeed = null, idsFeedRequest = 0;
function idsSources(reset = false) {
  const field = $('ids-ioc-select');
  const current = idsDraft?.config.file_ioc?.snapshot_sha256 || '';
  const selected = reset ? current : field.value;
  const latest = idsFeed?.entries?.find(e => e.name === 'iocs.json');
  field.replaceChildren(new Option('Без файловых IOC',''));
  if (current) field.add(new Option('Сохранённый снимок · ' + current.slice(0,12),current));
  if (latest && latest.sha256 !== current) field.add(new Option('Последний загруженный · ' + latest.sha256.slice(0,12), latest.sha256));
  if (selected && ![...field.options].some(o => o.value === selected)) {
    field.add(new Option('Снимок сменился. Выберите новый.',selected));
  }
  field.value = selected;
  const date = idsFeed?.success_at ? new Date(idsFeed.success_at).toLocaleString('ru-RU') : '';
  $('ids-ioc-info').textContent = latest ? [
    'iocs.json', date, latest.count.toLocaleString('ru-RU') + ' индикаторов всех типов',
    idsFeed.error ? 'Ошибка последнего обновления' : idsFeed.stale ? 'Снимок устарел' : ''
  ].filter(Boolean).join(' · ') : !idsFeed ? 'Нет данных о подписке.' :
    idsFeed.has_key ? 'Загрузите iocs.json в Security Feed.' : 'Настройте подписку Security Feed и загрузите iocs.json.';
}
async function idsLoadSources() {
  const id = ++idsFeedRequest;
  const feed = await api('/feed').catch(() => null);
  if (id !== idsFeedRequest) return;
  idsFeed = feed;
  idsSources();
}
const idsStarterRule = 'alert icmp any any -> $HOME_NET any (msg:"GFW ICMP echo request"; itype:8; sid:1000001; rev:1;)';

let etRequest = 0, etLoading = false, etCatalog = null, etSelection = {}, etDigest = '';
function etSummary() {
  const names = Object.keys(etSelection);
  const saved = idsDraft?.config.et;
  const same = saved?.digest === etDigest && names.length === Object.keys(saved.categories).length &&
    names.every(k => saved.categories[k] === etSelection[k]);
  const total = same ? saved.count : etCatalog?.digest === etDigest ? names.reduce((n,k) => n + (etCatalog?.counts[k] || 0), 0) : null;
  $('et-count').textContent = 'Выбрано категорий · ' + names.length + '   /   Сигнатур · ' + (total?.toLocaleString('ru-RU') || '—') +
    (same && saved.dependencies ? ' · из них вспомогательных без оповещений — ' + saved.dependencies : '');
}
function etRender() {
  const rows = $('et-rows');
  rows.replaceChildren();
  $('et-picker').hidden = !etCatalog && !Object.keys(etSelection).length;
  const query = $('et-search').value.toLowerCase().trim();
  const names = new Set([...Object.keys(etCatalog?.counts || {}), ...Object.keys(etSelection)]);
  for (const name of [...names].sort()) {
    if (!name.toLowerCase().includes(query)) continue;
    if (name.startsWith('ptopen-') && !$('et-pt').checked && !etSelection[name]) continue;
    const row = node('tr','');
    const select = node('select','');
    select.setAttribute('aria-label',name);
    select.add(new Option('Выкл.', ''));
    select.add(new Option('Событие','alert'));
    select.add(new Option('Блокировать в IPS','drop'));
    select.value = etSelection[name] || '';
    select.onchange = () => {
      if (select.value) etSelection[name] = select.value;
      else delete etSelection[name];
      etDigest = etCatalog?.digest || etDigest;
      etSummary();
      idsChanged();
    };
    const cell = node('td','');
    cell.append(select);
    row.append(node('td',name),node('td',etCatalog?.counts[name]?.toLocaleString('ru-RU') || '—'),cell);
    rows.append(row);
  }
  if (!rows.children.length) {
    const row = node('tr',''), cell = node('td','Категории не найдены');
    cell.colSpan = 3;
    row.append(cell);
    rows.append(row);
  }
  etSummary();
}
async function etLoad(download = false) {
  const req = ++etRequest;
  const source = $('et-source').value;
  $('et-license').hidden = source !== 'et-pro';
  $('et-download').hidden = !source;
  $('et-info').textContent = source ? 'Загрузка каталога…' : 'Можно использовать локальные правила и файловые IOC.';
  etLoading = true;
  idsButtons();
  try {
    const key = source === 'et-pro' ? $('et-key').value.trim() : '';
    if (download) $('et-key').value = '';
    const pt = $('et-pt').checked;
    const options = download ? {method:'POST', body:JSON.stringify({key,pt})} : {};
    const data = await api('/ids/et?source=' + (source || 'et-open'),options);
    if (req !== etRequest) return;
    $('et-key').value = '';
    $('et-key').placeholder = data.has_key ? 'Ключ сохранён' : 'Oinkcode';
    const u = data.update;
    const results = [];
    for (const [label, result] of [['ET',u?.et],['Файловые IOC',u?.ioc]]) {
      if (!result?.checked) continue;
      const state = result.error || (!result.changed ? 'без изменений' : u.failed ? 'обновление не применено' : 'обновлено');
      results.push(label + ' — ' + state);
    }
    if (!results.length || (u.failed && !u.et?.error && !u.ioc?.error)) results.push(u?.message);
    $('et-update').textContent = u?.message ? new Date(u.at).toLocaleString('ru-RU') + ' · ' + results.join(' · ') : 'По расписанию ещё не запускалось';
    $('et-update').classList.toggle('text-red-700',!!u?.failed);
    if (!source) return;
    etCatalog = data.catalog || null;
    if (download && etCatalog) {
      if (pt && etCatalog.pt_count && !Object.keys(etSelection).some(k => k.startsWith('ptopen-'))) {
        for (const k of Object.keys(etCatalog.counts)) if (k.startsWith('ptopen-')) etSelection[k] = 'alert';
      }
      if (!pt) for (const k of Object.keys(etSelection)) if (k.startsWith('ptopen-')) delete etSelection[k];
      idsChanged();
    }
    $('et-info').textContent = etCatalog ? [
      new Date(data.updated_at).toLocaleString('ru-RU'), Object.keys(etCatalog.counts).length + ' кат.',
      'Пропущено строк · ' + etCatalog.skipped,
      ...(etCatalog.pt_count ? ['PT Rules · ' + etCatalog.pt_count, 'Требуют DC_SERVERS · ' + etCatalog.pt_needs_dc] : [])
    ].join(' · ') : 'Загрузите каталог и выберите нужные категории.';
    if (download && etCatalog && etDigest !== etCatalog.digest && Object.keys(etSelection).length) {
      etDigest = etCatalog.digest;
      idsChanged();
    }
    if (!etDigest) etDigest = etCatalog?.digest || '';
    if (etCatalog && etDigest !== etCatalog.digest) $('et-info').textContent += ' · Сохранён более ранний снимок. Нажмите «Загрузить каталог» для замены.';
  } catch (e) {
    if (req === etRequest) $('et-info').textContent = e.message;
  } finally {
    if (req === etRequest) {
      etLoading = false;
      etRender();
      idsButtons();
    }
  }
}
function etReset(et) {
  etRequest++;
  etLoading = false;
  etCatalog = null;
  etSelection = {...et?.categories};
  $('et-pt').checked = Object.keys(etSelection).some(k => k.startsWith('ptopen-'));
  etDigest = et?.digest || '';
  $('et-source').value = et?.source || '';
  $('et-search').value = $('et-key').value = '';
  $('et-key').placeholder = 'Oinkcode';
  $('et-update').textContent = $('et-info').textContent = '';
  etRender();
}
$('et-source').onchange = () => {
  const source = $('et-source').value;
  etReset(source === idsDraft?.config.et?.source ? idsDraft.config.et : {source});
  if (!source) idsForm.elements.auto_et.checked = false;
  idsChanged();
  void etLoad();
};
$('et-download').onclick = () => etLoad(true);
$('et-search').oninput = etRender;
$('et-pt').onchange = () => {
  if (!$('et-pt').checked) {
    for (const k of Object.keys(etSelection)) if (k.startsWith('ptopen-')) delete etSelection[k];
  } else if (etCatalog?.pt_count) {
    for (const k of Object.keys(etCatalog.counts)) if (k.startsWith('ptopen-')) etSelection[k] = 'alert';
    etDigest = etCatalog.digest;
  } else {
    $('et-info').textContent = 'Для добавления PT Rules нажмите «Загрузить каталог».';
  }
  etRender();
  idsChanged();
};
for (const id of ['et-all','et-none']) $(id).onclick = () => {
  const query = $('et-search').value.toLowerCase().trim();
  for (const name of new Set([...Object.keys(etCatalog?.counts || {}), ...Object.keys(etSelection)])) {
    if (!name.toLowerCase().includes(query)) continue;
    if (name.startsWith('ptopen-') && !$('et-pt').checked) continue;
    if (id === 'et-all' && etCatalog?.counts[name]) etSelection[name] = 'alert';
    else delete etSelection[name];
  }
  etDigest = etCatalog?.digest || etDigest;
  etRender();
  idsChanged();
};
function idsPolicies() {
  return [...$('ids-interfaces').querySelectorAll('select')].filter(s => s.value);
}

function idsConfig() {
  const form = new FormData(idsForm);
  const enabled = idsPolicies();
  const ips = enabled.some(s => s.value === 'ips');
  return {
    enabled: form.has('enabled'), capture_threads:Number(form.get('capture_threads'))||0, tls_log:form.has('tls_log'),
    file_ioc_snapshot: form.get('file_ioc_snapshot'),
    mode: ips ? 'ips' : 'ids',
    failure_policy: ips ? form.get('failure_policy') : '',
    interfaces: enabled.map(s => s.dataset.name),
    passive: ips ? enabled.filter(s => s.value === 'ids').map(s => s.dataset.name) : [],
    auto_et: form.has('auto_et'),
    auto_ioc: form.has('auto_ioc'),
    update_hours: Number(form.get('update_hours')),
    et: {source:$('et-source').value, digest:etDigest, categories:etSelection},
    home_net: form.get('home_net').split(/[\s,]+/).filter(Boolean),
    rules: form.get('rules')
  };
}

function idsButtons() {
  const pending = idsState?.pending;
  const own = pending?.kind === 'ids';
  $('ids-save').disabled = etLoading || idsBusy || !idsDraft || !idsDirty;
  $('ids-plan').disabled = etLoading || idsBusy || !idsDraft;
  $('ids-example').disabled = idsBusy || !idsDraft || !!idsForm.elements.rules.value.trim();
  const pinned = idsDraft?.config.file_ioc?.snapshot_sha256;
  const active = idsState?.runtime.running && idsState.runtime.file_ioc_snapshot;
  const hashes = Object.values(idsDraft?.config.file_ioc?.lists || {}).reduce((n,list) => n + list.split('\n').length - 1,0);
  const info = [pinned ? 'Сохранено хешей · ' + hashes.toLocaleString('ru-RU') : 'В черновике нет IOC',
    active ? 'В работе · ' + active.slice(0,12) : 'Проверка трафика по IOC не активна'].join(' · ');
  $('ioc-file-pin').textContent = info;
  $('ids-ioc-runtime').textContent = info;
  const localCount = idsForm.elements.rules.value.split('\n').filter(line => line.trim() && !line.trim().startsWith('#')).length;
  $('ids-rule-count').textContent = 'Локальных · ' + localCount + ' / Категорий ET · ' + Object.keys(etSelection).length;
  $('ids-apply').disabled = idsBusy || idsDirty || !canApplyRevision(idsDraft, idsState);
  $('ids-pending').hidden = !pending;
  $('ids-pending-controls').hidden = !own;
  $('ids-confirm').disabled = idsBusy || !own || pending.status !== 'pending' || Date.parse(pending.deadline) <= Date.now();
  $('ids-rollback').disabled = idsBusy || !own;
  $('ids-alert-more').disabled = idsAlertsBusy;
  $('ids-alert-refresh').disabled = idsAlertsBusy;
  for (const field of idsForm.elements) if (field.matches('input,textarea,select')) field.disabled = idsBusy;
  $('ips-options').hidden = !idsPolicies().some(s => s.value === 'ips');
  $('et-download').disabled = etLoading || idsBusy || !idsDraft;
  $('et-pt').disabled = $('et-download').disabled || !$('et-source').value;
  $('et-key').disabled = etLoading || idsBusy;
  $('et-source').disabled = idsBusy || !idsDraft;
  for (const id of ['et-all','et-none']) $(id).disabled = etLoading || idsBusy;
  if (etLoading) for (const el of $('et-picker').querySelectorAll('select')) el.disabled = true;
  if (!pending) return;
  if (!own) {
    $('ids-pending-text').textContent = 'Дождитесь завершения другого изменения на агенте.';
    return;
  }
  const seconds = Math.max(0, Math.ceil((Date.parse(pending.deadline) - Date.now()) / 1000));
  $('ids-pending-text').textContent = pending.status === 'pending'
    ? `Ревизия ${pending.revision} · до автоматического отката ${seconds} сек.`
    : (changeLabels[pending.status] || pending.status) + (pending.error ? ' · ' + pending.error : '');
}

function renderIDS(links) {
  const c = idsDraft.config;
  idsSources(true);
  idsForm.elements.enabled.checked = c.enabled;
  idsForm.elements.capture_threads.value=String(c.capture_threads||0);
  idsForm.elements.tls_log.checked=!!c.tls_log;
  idsForm.elements.auto_et.checked = !!c.auto_et;
  idsForm.elements.auto_ioc.checked = !!c.auto_ioc;
  idsForm.elements.update_hours.value = c.update_hours || 24;
  etReset(c.et);
  void etLoad();
  idsForm.elements.failure_policy.value = c.failure_policy || 'closed';
  idsForm.elements.home_net.value = c.home_net.join('\n');
  idsForm.elements.rules.value = c.rules || '';
  const devices = new Map(links.filter(l => !l.loopback && l.mac).map(l => [l.name, l.up]));
  for (const name of c.interfaces) if (!devices.has(name)) devices.set(name, false);
  const list = $('ids-interfaces');
  list.replaceChildren();
  for (const [name, up] of devices) {
    const label = node('label', '', 'flex items-center justify-between gap-3');
    const input = node('select', '');
    input.dataset.name = name;
    input.add(new Option('Выкл.', ''));
    input.add(new Option('IDS · наблюдение', 'ids'));
    input.add(new Option('IPS · проверка транзита', 'ips'));
    input.value = !c.interfaces.includes(name) ? '' : c.passive?.includes(name) ? 'ids' : c.mode || 'ids';
    label.append(node('span', name + (up ? '' : ' · недоступен')), input);
    list.append(label);
  }
  if (!devices.size) list.append(node('span', 'Подходящие интерфейсы не найдены', 'text-slate-500'));
  if (!idsDirty) $('ids-dirty').textContent = 'Сохранённая ревизия ' + idsDraft.revision;
  idsButtons();
}

function showInspectionWorkers(rows) {
  const box=$('inspection-workers');
  box.replaceChildren();
  if (!rows?.length) return;
  const title=node('h3','Очереди правил МСЭ','font-semibold');
  const list=node('div','','table-wrap');
  const table=node('table','','grid-table');
  const head=table.createTHead().insertRow();
  for (const label of ['NFQUEUE','Проверки','Состояние','Файлы с хешем','Срабатывания IOC']) head.append(node('th',label));
  const body=table.createTBody();
  for (const item of rows) {
    const row=body.insertRow();
    for (const value of [item.queue,inspectionSummary(item.profile),item.running?'Работает':'Остановлена',item.files?.hashed??'—',item.files?.alerts??'—']) row.insertCell().textContent=value;
  }
  list.append(table);
  box.append(title,list);
}

async function pollIDS() {
  const session = idsSession;
  try {
    const state = await api('/ids/state');
    if (session !== idsSession) return;
    idsState = state;
    showFileActivity('ids-file-activity',state);
    showInspectionWorkers(state.runtime?.inspections);
    const runtime = state.runtime;
    const mode = runtime.mode === 'ips' ? 'IPS' : 'IDS';
    const revision = state.confirmed_revision || 'ещё нет';
    $('ids-state').textContent = !state.enabled ? 'Suricata недоступен на агенте. Можно подготовить черновик.' :
      `${runtime.running ? 'Suricata ' + mode + ' работает · ' + runtime.interfaces.join(', ') : 'Suricata остановлен'} · Подтверждённая ревизия ${revision}` +
      (runtime.passive?.length ? ' · IDS ' + runtime.passive.join(', ') : '') +
      (runtime.et_count ? ' · ET ' + runtime.et_count.toLocaleString('ru-RU') : '') +
      (runtime.error ? ' · ' + runtime.error : '') +
      (runtime.dropped_events ? ' · Не записано коллектором ' + runtime.dropped_events : '');
    const queue = runtime.queue;
    const failure = state.failure_policy === 'open' ? 'fail-open' : state.failure_policy === 'closed' ? 'fail-closed' : '';
    $('ips-state').textContent = [
      state.ips_queue && state.ips_hooked ? 'NFQUEUE ' + state.ips_queue : '',
      failure,
      queue ? `В очереди ${queue.waiting} · Потери ${queue.kernel_dropped + queue.user_dropped}` : '',
      state.ips_error || ''
    ].filter(Boolean).join(' · ');
  } catch (error) {
    if (session !== idsSession) return;
    idsState = null;
    showFileActivity('ids-file-activity',null);
    showInspectionWorkers();
    $('ids-state').textContent = error.message;
    $('ips-state').textContent = '';
  }
  idsButtons();
}

async function refreshIDS() {
  if (location.hash === '#ioclog') return Promise.all([pollIDS(),loadIDSAlerts()]);
  const session = idsSession;
  await Promise.all([
    (async () => {
      if (idsDirty || idsBusy) return;
      try {
        const [draft, links] = await Promise.all([api('/ids/config'), api('/interfaces').catch(() => [])]);
        if (session !== idsSession || idsDirty || idsBusy) return;
        idsDraft = draft;
        renderIDS(links);
      } catch (error) {
        if (session === idsSession) $('ids-error').textContent = error.message;
      }
    })(),
    idsLoadSources(),
    pollIDS(),
    location.hash === '#alerts' && loadIDSAlerts()
  ]);
}

async function idsAction(action) {
  if (!idsDraft || idsBusy) return;
  const session = idsSession;
  idsBusy = true;
  $('ids-error').textContent = '';
  idsButtons();
  try {
    await action();
  } catch (error) {
    if (session === idsSession) $('ids-error').textContent = error.message;
  } finally {
    if (session === idsSession) {
      idsBusy = false;
      await pollIDS();
      await pollChanges();
    }
  }
}

$('ids-example').onclick = () => {
  const field = idsForm.elements.rules;
  if (field.value.trim()) return;
  field.value = idsStarterRule;
  field.dispatchEvent(new Event('input',{bubbles:true}));
  field.focus();
};

function idsChanged() {
  idsDirty = true;
  $('ids-error').textContent = '';
  $('ids-preview').hidden = true;
  $('ids-dirty').textContent = 'Есть несохранённые изменения';
  idsButtons();
}
idsForm.addEventListener('input',e => {
  if (!['et-key','et-search'].includes(e.target.id)) idsChanged();
});
for (const name of ['auto_et','auto_ioc','update_hours']) idsForm.elements[name].addEventListener('input',idsChanged);
$('ids-ioc-select').addEventListener('input',idsChanged);

idsForm.addEventListener('submit', event => {
  event.preventDefault();
  const config = idsConfig();
  const session = idsSession;
  void idsAction(async () => {
    const saved = await api('/ids/config', {
      method: 'PUT', headers: {'If-Match': JSON.stringify(String(idsDraft.revision))}, body: JSON.stringify(config)
    });
    if (session !== idsSession) return;
    idsDraft = saved;
    idsSources(true);
    idsDirty = false;
    $('ids-dirty').textContent = 'Сохранённая ревизия ' + saved.revision;
  });
});

$('ids-plan').addEventListener('click', () => {
  const config = idsConfig();
  const session = idsSession;
  void idsAction(async () => {
    const plan = await api('/ids/plan', {method: 'POST', body: JSON.stringify(config)});
    if (session !== idsSession) return;
    $('ids-preview').textContent = [...plan.actions, ...plan.warnings].join('\n');
    $('ids-preview').hidden = false;
  });
});

$('ids-apply').addEventListener('click', () => {
  if (idsDirty || !idsDraft || idsState?.pending) return;
  const seconds = Number($('ids-timeout').value);
  if (!Number.isInteger(seconds) || seconds < 30 || seconds > 600) {
    $('ids-error').textContent = 'Укажите срок подтверждения 30–600 секунд.';
    return;
  }
  void idsAction(() => api('/ids/apply', {
    method: 'POST', body: JSON.stringify({id: crypto.randomUUID(), revision: idsDraft.revision, timeout_seconds: seconds})
  }));
});

for (const action of ['confirm', 'rollback']) {
  $('ids-' + action).addEventListener('click', () => {
    const p = idsState?.pending;
    if (p?.kind !== 'ids') return;
    void idsAction(() => api('/ids/changes/' + encodeURIComponent(p.id) + '/' + action, {method: 'POST', body: '{}'}));
  });
}

$('ids-logs').addEventListener('click', async () => {
  const session = idsSession;
  try {
    const lines = await api('/ids/logs');
    if (session !== idsSession) return;
    $('ids-log-output').textContent = lines.join('\n') || 'Журнал движка пуст.';
    $('ids-log-output').hidden = false;
  } catch (error) {
    if (session === idsSession) {
      $('ids-log-output').hidden = false;
      $('ids-log-output').textContent = error.message;
    }
  }
});

async function loadIDSAlerts(older = false) {
  if (older && (idsAlertsBusy || !idsAlertsBefore)) return;
  const request = ++alertRequest;
  const onlyIOC = location.hash === '#ioclog';
  const params = new URLSearchParams();
  if (onlyIOC) params.set('ioc','1');
  if (older) params.set('before',idsAlertsBefore);
  else {
    idsAlertsBefore = 0;
    $('ids-alert-heading').textContent = onlyIOC ? 'Совпадения по хешам файлов' : 'Алерты Suricata';
    $('ids-alerts').replaceChildren();
    $('ids-alert-status').textContent = 'Загрузка…';
    $('ids-alert-more').hidden = true;
  }
  const session = idsSession;
  idsAlertsBusy = true;
  idsButtons();
  try {
    const alerts = await api('/ids/alerts' + (params.size ? '?' + params : ''));
    if (session !== idsSession || request !== alertRequest) return;
    if (onlyIOC && alerts.some(a => a.sid < 3980001 || a.sid > 3980003 || !a.message?.startsWith('Security Feed: файловый IOC '))) {
      throw new Error('Для фильтра по IOC обновите агент GFW.');
    }
    const list = $('ids-alerts');

    for (const alert of alerts) {
      const item = node('li', '', 'py-3');
      const address = (host, port) => port ? (host.includes(':') ? '[' + host + ']:' + port : host + ':' + port) : host;
      item.append(node('p', alert.message, 'break-words text-sm font-medium'));
      item.append(node('p', `${new Date(alert.at).toLocaleString('ru-RU')} · ${alert.interface ? alert.interface + ' · ' : ''}${alert.protocol} · ${alert.action === 'blocked' ? 'Заблокировано · ' : ''}SID ${alert.sid} · Приоритет ${alert.severity}`, 'mt-1 text-xs text-slate-600'));
      item.append(node('p', address(alert.src, alert.src_port) + ' → ' + address(alert.dst, alert.dst_port), 'mt-1 break-all font-mono text-xs text-slate-600'));
      list.append(item);
    }
    idsAlertsBefore = alerts.length === 100 && list.children.length < 1000 ? alerts.at(-1).id : 0;
    $('ids-alert-more').hidden = !idsAlertsBefore;
    $('ids-alert-status').textContent = list.children.length ? `Событий в журнале · ${list.children.length}` : onlyIOC ? 'В журнале нет совпадений по файловым IOC.' : 'Алертов пока нет.';
  } catch (error) {
    if (session === idsSession && request === alertRequest) $('ids-alert-status').textContent = error.message;
  } finally {
    if (session === idsSession && request === alertRequest) {
      idsAlertsBusy = false;
      idsButtons();
    }
  }
}

$('ids-alert-refresh').addEventListener('click', () => loadIDSAlerts());
$('ids-alert-more').addEventListener('click', () => loadIDSAlerts(true));

$('ioc-file-form').addEventListener('submit', async event => {
  event.preventDefault();
  const file = $('ioc-file').files[0];
  if (!file) return;
  const output = $('ioc-file-result');
  const button = $('ioc-file-check');
  const session = idsSession;
  output.hidden = false;
  if (file.size > 16 * 1024 * 1024) {
    output.textContent = 'Файл больше 16 МиБ.';
    return;
  }
  button.disabled = true;
  output.textContent = 'Вычисляем хэши и проверяем IOC…';
  try {
    const data = await api('/ids/file-ioc/scan', {
      method: 'POST', headers: {'Content-Type': 'application/octet-stream'}, body: file
    });
    if (session !== idsSession) return;
    const matches = data.matches.map(m => [m.algorithm.toUpperCase(), m.hash, m.source, m.threat].filter(Boolean).join(' · '));
    output.textContent = [
      data.matches.length ? 'Найдены совпадения с IOC' : 'Совпадений в этом снимке нет',
      data.snapshot_at ? 'Снимок от ' + new Date(data.snapshot_at).toLocaleString('ru-RU') : '',
      'SHA-256 файла · ' + data.hashes.sha256,
      ...matches,
      data.more_matches ? 'Показаны первые 20 совпадений.' : ''
    ].filter(Boolean).join('\n');
  } catch (error) {
    if (session === idsSession) output.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

function resetIDS() {
  idsSession++;
  $('ids-file-activity').replaceChildren();
  showInspectionWorkers();
  $('ioc-file-form').reset();
  $('ioc-file-result').replaceChildren();
  $('ioc-file-result').hidden = true;
  idsFeedRequest++;
  idsDraft = idsState = idsFeed = null;
  idsSources(true);
  idsDirty = idsBusy = idsAlertsBusy = false;
  idsAlertsBefore = 0;
  idsForm.reset();
  etReset(null);
  for (const id of ['ids-interfaces', 'ids-alerts', 'ids-log-output', 'ids-error', 'ids-state', 'ips-state', 'ids-dirty', 'ids-preview', 'ids-alert-status']) $(id).replaceChildren();
  for (const id of ['ids-preview', 'ids-log-output', 'ids-alert-more']) $(id).hidden = true;
  idsButtons();
}

setInterval(() => {
  if (!$('page-ids').hidden && !$('app').hidden && !idsBusy) void pollIDS();
}, 3000);
setInterval(() => { if (!$('page-ids').hidden) idsButtons(); }, 1000);
