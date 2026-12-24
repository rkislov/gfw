'use strict';

function clockLists(config) {
  const ntp = config.ntp;
  return {
    servers: [...(ntp?.servers || [])],
    subnets: ntp?.allow ? [ntp.allow] : [...(ntp?.subnets || [])]
  };
}

function clockEditor(key, title, label, placeholder, limit) {
  const panel = $('ntp-' + key);
  const list = node('div', '');
  list.id = panel.id + '-list';
  const form = node('form', '', 'grid gap-4 p-5');
  form.id = panel.id + '-form';
  const field = node('label', label);
  const input = node('input', '');
  input.required = true;
  input.placeholder = placeholder;
  input.name = key;
  input.autocomplete = 'off';
  field.append(input);
  const submit = node('button', 'Внести в черновик', 'control primary');
  submit.type = 'submit';
  form.append(field, submit);
  panel.append(list, form);
  let index = -1;
  registerEditor(form.id, list.id, title, () => { index = -1; });
  const add = panel.querySelector('.module-title button');

  function update(i, value) {
    if (!networkSnapshot || networkBusy) return false;
    const cfg = networkSnapshot.config;
    const next = clockLists(cfg);
    const rows = next[key];
    if (value === null) {
      if (key === 'servers' && rows.length === 1 && next.subnets.length) {
        message('Сначала удалите подсети клиентов или измените адрес последнего сервера.');
        return false;
      }
      rows.splice(i, 1);
    } else {
      if (!value || /[\s,]/.test(value) || (key === 'subnets' && !value.includes('/'))) {
        throw new Error('Введите одно значение. Например, ' + placeholder);
      }
      if (rows.some((v, j) => i !== j && v.toLowerCase() === value.toLowerCase())) {
        throw new Error('Такая запись уже есть в списке.');
      }
      if (i < 0) rows.push(value);
      else rows[i] = value;
    }
    if (!next.servers.length) delete cfg.ntp;
    else cfg.ntp = next;
    networkMarkDirty();
    networkRender();
    return true;
  }
  form.onsubmit = e => {
    e.preventDefault();
    try {
      if (update(index, input.value.trim())) finishEditor(form);
    } catch (error) {
      form.closest('dialog').querySelector('.editor-note').textContent = error.message;
      input.focus();
    }
  };
  return data => {
    const rows = data[key];
    add.disabled = rows.length >= limit || (key === 'subnets' && !data.servers.length);
    const empty = key === 'servers' ? 'Серверы GFW не заданы.' :
      data.servers.length ? 'Только синхронизация шлюза.' : 'Сначала добавьте сервер времени.';
    const servers = key === 'servers';
    const headers = servers ? ['Сервер', 'Состояние', 'Уровень', 'Смещение', 'Действия'] : ['Подсеть', 'Действия'];
    policyTable(list.id, headers, rows.map((value, i) => [
      ...(servers ? [value, '—', '—', '—'] : [value]), editActions(value, () => {
        index = i;
        input.value = value;
        showEditor(form.id);
      }, () => update(i, null))
    ]), empty);
  };
}

const clockServers = clockEditor('servers', 'Сервер времени', 'Имя или IP-адрес', 'ntp1.vniiftri.ru', 8);
const clockSubnets = clockEditor('subnets', 'Подсеть клиентов', 'Подсеть IPv4 или IPv6', '10.2.0.0/24', 256);

function renderNTP(config) {
  const data = clockLists(config);
  clockServers(data);
  clockSubnets(data);
  drawClockSources(clockSample);
}

let clockBusy = false, clockSample = null;
const clockMS = value => value.toLocaleString('ru-RU', {maximumFractionDigits:4}) + ' мс';

function drawClockSources(sample) {
  const values = networkSnapshot?.config.ntp?.servers || [];
  const rows = $('ntp-servers-list').querySelectorAll('tbody tr');
  const states = {'+':'Участвует', '-':'Резерв', '?':'Ожидание', 'x':'Расхождение', '~':'Нестабилен'};
  values.forEach((value,i) => {
    const row = rows[i];
    if (!row || row.cells.length !== 5) return;
    const source = sample?.sources?.find(s => s.name.toLowerCase() === value.toLowerCase() || s.address === value);
    const chosen = sample?.state === 'synced' && source?.selection === '*' && source.address === sample.source;
    const label = chosen ? 'Выбран' : source ? (states[source.selection] || 'Ожидание') :
      !sample?.sources?.length ? 'Нет данных' : 'Вне списка chrony';
    row.classList.toggle('ntp-selected', chosen);
    row.cells[0].replaceChildren(node('strong',value));
    if (source && source.address !== value) row.cells[0].append(node('small',source.address));
    const badge = node('span',label,'ntp-tag');
    if (source) {
      badge.dataset.state = chosen ? 'selected' : source.selection;
      badge.title = 'Доступность за 8 опросов (reach) · ' + source.reach;
    }
    row.cells[1].replaceChildren(badge);
    row.cells[2].textContent = source?.stratum || '—';
    row.cells[3].textContent = source?.stratum && Number(source.reach) ? clockMS(source.offset_ms) : '—';
  });
}


async function refreshClock() {
  if (clockBusy || !isAdmin() || $('app').hidden || location.hash !== '#ntp') return;
  clockBusy = true;
  const badge = $('ntp-health'), details = $('ntp-tracking'), hint = $('ntp-owner');
  try {
    const s = await api('/network/ntp');
    if ($('app').hidden || location.hash !== '#ntp') return;
    clockSample = s;
    drawClockSources(s);
    const synced = s.state === 'synced';
    badge.className = 'wan-badge' + (synced ? ' healthy' : '');
    badge.textContent = ({synced:'Синхронизировано', unsynced:'Нет синхронизации', local:'Локальные часы'})[s.state] || 'Нет данных';
    details.replaceChildren();
    if (synced) {
      for (const [label, value] of [
        ['Выбранный сервер', s.selected || s.source], ['Уровень шлюза', s.stratum],
        ['Смещение', clockMS(s.offset_ms)],
        ['Последняя синхронизация', new Date(s.reference * 1000).toLocaleString('ru-RU')]
      ]) {
        const item = node('div', '');
        item.append(node('dt', label), node('dd', String(value)));
        if (label === 'Выбранный сервер' && s.selected && s.selected !== s.source) item.append(node('small',s.source));
        details.append(item);
      }
    }
    $('ntp-provider').textContent = s.system ? 'Системная chrony' : 'Служба времени';
    hint.textContent = s.state === 'unavailable' ? 'Проверьте доступность chronyd и chronyc.' :
      s.managed ? '' : 'Сейчас действуют настройки ОС. После применения GFW будет управлять источниками и подсетями.';
  } catch (error) {
    clockSample = null;
    drawClockSources(null);
    details.replaceChildren();
    badge.className = 'wan-badge down';
    badge.textContent = 'Нет связи с агентом';
    hint.textContent = error.message;
  } finally { clockBusy = false; }
}
setInterval(() => { if (!document.hidden) void refreshClock(); }, 15000);

// NFLOG gives individual decisions. Chrony's counters describe a separate
// time range, and remain useful when no traffic store is connected.
const ntpJournal = (() => {
  const form = $('ntp-search'), client = form.elements.client;
  let active = false, number = 1, applied, pending, timer;

  function clientLink(address) {
    if (!address) return '—';
    const button = node('button',address,'text-link');
    button.type = 'button';
    button.title = 'Показать запросы клиента';
    button.onclick = () => {
      client.value = address;
      search();
      form.scrollIntoView({block:'nearest'});
    };
    return button;
  }

  function showEvents(events) {
    const rows = events.slice(0,100);
    const rules = trafficRules();
    $('ntp-rows').replaceChildren(...rows.map(e => {
      const row = node('tr');
      const verdict = node('span',trafficActions[e.action] || e.action,'verdict');
      if (Object.hasOwn(trafficActions,e.action)) {
        verdict.classList.add(e.action);
        verdict.prepend(uiIcon(e.action));
      }
      const name = !dirty && snapshot?.revision === e.revision && rules.get(e.rule);
      const rule = node('span',name || trafficSystemRules[e.rule] || e.rule || '—');
      rule.title = (e.rule || '') + ' · Ревизия ' + e.revision;
      for (const value of [new Date(e.at_ms).toLocaleString('ru-RU'),clientLink(e.src),e.sport || '—',
        trafficEndpoint(e.dst,e.dport),verdict,rule]) row.insertCell().append(value);
      return row;
    }));
    $('ntp-results').hidden = !rows.length;
    $('ntp-pages').hidden = number === 1 && events.length <= 100;
    $('ntp-prev').disabled = number === 1;
    $('ntp-next').disabled = events.length <= 100 || number >= 10000;
    $('ntp-page').textContent = 'Страница ' + number;
    $('ntp-note').textContent = (rows.length ? 'Событий на странице · ' + rows.length : 'Запросов за выбранный период не найдено') +
      ' · ' + new Date().toLocaleTimeString('ru-RU') + (number > 1 ? ' · Обновление приостановлено' : '');
  }

  function showClients(report) {
    const list = report.clients || [];
    $('ntp-client-title').textContent = 'Клиенты chrony · ' + list.length + (report.truncated ? '+' : '');
    $('ntp-client-note').textContent = 'Счётчики запросов по данным chrony. Фильтры журнала на них не влияют.' +
      (report.truncated ? ' Показаны 10 000 последних клиентов.' : '');
    policyTable('ntp-client-list',['Клиент','Последний запрос','Запросы NTP','Отброшено chrony'],
      list.map(c => [clientLink(c.address), c.last ? new Date(c.last*1000).toLocaleString('ru-RU') : '—',
        trafficNumber(c.requests),trafficNumber(c.dropped)]),'У chrony пока нет записей о клиентах NTP.');
  }

  function stop() {
    clearTimeout(timer);
    pending?.abort();
    pending = null;
  }

  async function refresh(background = false) {
    stop();
    if (!active || !isAdmin() || $('app').hidden) return;
    pending = new AbortController();
    const {signal} = pending;
    const q = new URLSearchParams(applied);
    q.set('page',String(number));
    const query = async (path,render,fail) => {
      try {
        const data = await api(path,{signal});
        if (!signal.aborted) render(data);
      } catch (e) {
        if (!signal.aborted) fail(e.message);
      }
    };
    const tasks = [query('/traffic/events?'+q,showEvents,error => {
      $('ntp-results').hidden = $('ntp-pages').hidden = true;
      $('ntp-note').textContent = error;
    })];
    if ($('ntp-clients').open && !(background && $('ntp-client-list').contains(document.activeElement))) tasks.push(query('/network/ntp/clients',showClients,error => {
      $('ntp-client-title').textContent = 'Клиенты chrony';
      $('ntp-client-note').textContent = error;
      $('ntp-client-list').replaceChildren();
    }));
    await Promise.all(tasks);
    if (!signal.aborted && number === 1 && $('ntp-live').checked && !document.hidden) {
      timer = setTimeout(() => {
        if (!document.hidden) void refresh(true);
      },15000);
    }
  }

  function search() {
    number = 1;
    applied = new URLSearchParams({kind:'rule',proto:'17',hours:form.elements.hours.value});
    applied.append('filter','direction:eq:input');
    applied.append('filter','dport:eq:123');
    if (client.value.trim()) applied.append('filter','src:eq:'+client.value.trim());
    if (form.elements.verdict.value) applied.set('action',form.elements.verdict.value);
    $('ntp-note').textContent = 'Поиск…';
    void refresh();
  }

  form.onsubmit = e => { e.preventDefault(); search(); };
  form.onreset = () => queueMicrotask(() => { if (active) search(); });
  $('ntp-prev').onclick = () => { if (number>1) { number--; void refresh(); } };
  $('ntp-next').onclick = () => { number++; void refresh(); };
  $('ntp-live').onchange = () => void refresh();
  $('ntp-clients').ontoggle = () => { if (active && $('ntp-clients').open) void refresh(); };
  document.addEventListener('visibilitychange',() => {
    if (active && !document.hidden && number === 1 && $('ntp-live').checked) void refresh();
  });
  return {refresh, page(name) {
    stop();
    active = name === 'ntplog';
    if (active) return search();
    $('ntp-rows').replaceChildren();
    $('ntp-client-list').replaceChildren();
    $('ntp-results').hidden = $('ntp-pages').hidden = true;
    if (!name) {
      form.reset();
      $('ntp-clients').open = false;
      $('ntp-client-title').textContent = 'Клиенты chrony';
      $('ntp-client-note').textContent = '';
      tableViews.delete('ntp-client-list');
    }
  }};
})();
