'use strict';

const serviceMonitor = (() => {
  const form = $('mon-form'), fields = form.elements;
  const states = {ok:'В норме',off:'Отключено',error:'Проблема',unknown:'Ожидание'};
  const kinds = {incident:'Сбой',recovered:'Восстановлено',restart:'Перезапуск',failed:'Ошибка запуска',disabled:'Отключено'};
  const modes = {services:'auto_services',ids:'auto_ids',fess:'auto_fess'};
  const size = 25;
  let latest, timer, generation = 0, offset = 0, modified = false, busy = false, revision;
  function notice(text, error = false) {
    $('mon-message').textContent = text;
    $('mon-message').className = 'mt-2 text-sm ' + (error ? 'text-red-700' : 'text-teal-700');
    $('mon-dirty').textContent = modified ? (error ? text : 'Есть несохранённые изменения') : '';
  }
  function badge(text,state) {
    const b = node('span',text,'xdp-badge');
    b.dataset.state = state === 'ok' ? 'active' : state === 'unknown' ? 'pending' : state;
    return b;
  }
  function row(body,...cells) {
    const tr = body.insertRow();
    for (const cell of cells) tr.insertCell().append(cell);
  }
  function checks() {
    const body = $('mon-checks'), filter = $('mon-filter').value;
    body.replaceChildren();
    for (const check of latest?.checks || []) {
      if (filter && check.state !== filter) continue;
      let action = '—', mode = '—';
      if (check.restart) {
        mode = latest.settings[modes[check.id]] ? 'Автоматически' : 'Вручную';
        action = node('button','Перезапустить','text-link');
        action.disabled = busy;
        action.onclick = () => {
          if (confirm('Перезапустить ' + check.name + ' с подтверждёнными настройками? Возможен краткий перерыв в работе.')) {
            void run('/restart',{id:check.id,revision:check.revision},'Перезапуск выполнен. Состояние обновится при следующей проверке.');
          }
        };
      } else if (['openvpn','ipsec','xdp'].includes(check.id) && check.state !== 'off') mode = 'Linux-агент';
      const detail = node('span',check.detail || '—');
      const delta = check.nic_delta;
      if (delta?.xdp_valid) {
        const blocks = node('div','XDP · фид ' + delta.feed + ' · вручную ' + delta.manual + ' · исключено из RX ' + delta.excluded,'text-xs text-slate-500');
        detail.append(blocks);
      }
      row(body,check.name,badge(states[check.state],check.state),detail,mode,action);
    }
    if (!body.rows.length) { row(body,'Нет показателей для отображения'); body.rows[0].cells[0].colSpan = 5; }
  }
  function history() {
    const body = $('mon-events'), entries = latest?.events || [];
    offset = Math.min(offset, Math.max(0, Math.ceil(entries.length / size) - 1) * size);
    body.replaceChildren();
    for (const e of entries.slice(offset,offset+size)) {
      const state = e.kind === 'recovered' ? 'ok' : ['incident','failed'].includes(e.kind) ? 'error' : 'off';
      row(body,new Date(e.at).toLocaleString('ru-RU'),e.name,badge(kinds[e.kind],state),e.detail);
    }
    $('mon-position').textContent = entries.length ? (offset+1)+'–'+Math.min(entries.length,offset+size)+' из '+entries.length : 'Пока нет событий';
    $('mon-prev').disabled = offset === 0;
    $('mon-next').disabled = offset + size >= entries.length;
  }
  function edit() {
    modified = false;
    revision = latest.settings.revision;
    form.reset();
    for (const [k,v] of Object.entries(latest.settings)) {
      const f = fields.namedItem(k);
      if (!f) continue;
      if (f.type === 'checkbox') f.checked = v;
      else f.value = v;
    }
    fields.token.placeholder = latest.has_token ? 'Токен сохранён' : 'Токен бота';
    fields.password.placeholder = latest.has_password ? 'Пароль сохранён' : '';
    $('mon-dirty').textContent = '';
  }
  function controls() {
    $('mon-fields').disabled = !latest || busy;
    $('mon-refresh').disabled = busy;
    for (const b of form.querySelectorAll('[data-test-channel]')) {
      const ch = b.dataset.testChannel;
      b.disabled = busy || modified || !latest?.settings[ch === 'smtp' ? 'email' : ch] || (ch === 'siem' && !latest.siem_ready);
      $('mon-'+ch).textContent = ch === 'siem' && !latest?.siem_ready ? 'Приёмник не настроен' : latest?.delivery?.[ch] || '';
    }
  }
  function render(data) {
    latest = data;
    const items = data.checks || [], errors = items.filter(c => c.state === 'error').length;
    $('mon-summary').textContent = items.length ? 'Показателей — '+items.length+'  /  Требуют внимания — '+errors : 'Ожидается первая проверка';
    $('mon-time').textContent = items.length ? 'Проверено '+new Date(data.checked).toLocaleString('ru-RU') : '';
    $('mon-queue').textContent = 'Уведомлений в очереди · '+data.queued+' из 512   /   Не доставлено · '+data.dropped;
    if (!modified) edit();
    checks(); history(); controls();
  }
  async function load() {
    if (busy) return;
    const g = ++generation;
    try {
      const data = await api('/monitor');
      if (g === generation) render(data);
    } catch (e) { if (g === generation) notice(e.message,true); }
  }
  async function run(path,body,success) {
    if (busy) return;
    const g = ++generation;
    busy = true;
    controls(); checks(); notice('Выполняется…');
    try {
      const data = await api('/monitor'+path,{method:path ? 'POST' : 'PUT',body:JSON.stringify(body)});
      if (g !== generation) return;
      if (!path) modified = false;
      if (data.settings) render(data);
      notice(success);
    } catch (e) { if (g === generation) notice(e.message,true); }
    finally { if (g === generation) { busy = false; controls(); checks(); } }
  }
  $('mon-filter').onchange = checks;
  $('mon-prev').onclick = () => { offset -= size; history(); };
  $('mon-next').onclick = () => { offset += size; history(); };
  $('mon-refresh').onclick = () => { notice(''); void load(); };
  $('mon-cancel').onclick = () => { edit(); controls(); notice(''); };
  form.oninput = () => { modified = true; notice(''); controls(); };
  form.onsubmit = e => {
    e.preventDefault();
    const settings = {revision};
    for (const f of fields) {
      if (!f.name || f.name.startsWith('clear_')) continue;
      settings[f.name] = f.type === 'checkbox' ? f.checked : f.type === 'number' ? f.valueAsNumber : f.type === 'password' ? f.value : f.value.trim();
    }
    void run('',{settings,clear_token:fields.clear_token.checked,clear_password:fields.clear_password.checked},'Настройки сохранены');
  };
  for (const b of form.querySelectorAll('[data-test-channel]')) {
    b.onclick = () => void run('/test',{channel:b.dataset.testChannel,revision},'Тестовое сообщение отправлено');
  }
  function page(name) {
    clearInterval(timer);
    if (!['running','incidents','notifications'].includes(name)) return;
    void load();
    if (name !== 'notifications') timer = setInterval(load,15000);
  }
  function reset() {
    clearInterval(timer); generation++;
    busy = modified = false; latest = undefined; offset = 0;
    form.reset(); $('mon-filter').value = '';
    for (const id of ['mon-summary','mon-time','mon-queue','mon-checks','mon-events','mon-position']) $(id).replaceChildren();
    controls(); notice('');
  }
  return {page,reset};
})();
