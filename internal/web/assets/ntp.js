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
