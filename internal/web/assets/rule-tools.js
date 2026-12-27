'use strict';

// Groups and headings annotate the existing ordered list. No implicit rules
// or synthetic IDs are ever passed to the selection and reorder handlers.
function allGroups() {
  return [...new Set(snapshot.config.rules.flatMap(r => r.groups || []))].sort((a,b) => a.localeCompare(b,'ru'));
}
function parseGroups(text) {
  const groups = new Map();
  for (const part of text.split(',')) {
    const name = part.trim();
    if (!name) continue;
    if ([...name].length > 40 || /\p{Cc}/u.test(name)) throw new Error('В названии группы допустимо до 40 символов без управляющих знаков.');
    groups.set(name.toLowerCase(),name);
  }
  if (groups.size > 8) throw new Error('Одно правило может входить максимум в 8 групп.');
  return [...groups.values()];
}
function groupButton(group,fn) {
  const hue = [...group].reduce((n,c) => (n*31+c.codePointAt(0))%5,0);
  const b = node('button',group,'rule-tag tint-'+hue);
  b.type = 'button';
  b.onclick = fn;
  return b;
}
function groupChoices(form) {
  const field = form.elements.groups;
  const choices = form.querySelector('.group-choices');
  const buttons = allGroups().map(group => groupButton(group,() => {
    const selected = field.value.split(',').map(g=>g.trim()).filter(Boolean);
    const i = selected.indexOf(group);
    if (i < 0) selected.push(group); else selected.splice(i,1);
    field.value = selected.join(', ');
    field.oninput();
  }));
  choices.replaceChildren(...buttons);
  choices.hidden = !buttons.length;
  field.oninput = () => {
    const selected = new Set(field.value.split(',').map(g=>g.trim()));
    for (const b of buttons) b.setAttribute('aria-pressed',String(selected.has(b.textContent)));
  };
  field.oninput();
}

function separatorRow(rule) {
  const row = node('tr','','rule-separator');
  const cell = row.insertCell();
  cell.colSpan = 11;
  const edit = node('button',rule.separator);
  edit.title = 'Изменить или убрать разделитель';
  edit.append(uiIcon('edit'));
  edit.onclick = () => openBatch('separator',[rule]);
  cell.append(edit);
  return row;
}

const batchForm = $('rule-batch-form');
const batchSchedule = $('schedule-fields').cloneNode(true);
batchSchedule.id = 'batch-schedule';
$('batch-error').before(batchSchedule);
for (const form of [batchForm,$('rule-form')]) {
  const f = form.elements;
  f.schedule_duration.onchange = updateScheduleDuration;
  for (const b of form.querySelectorAll('[data-preset]')) b.onclick = () => {
    const preset = b.dataset.preset;
    f.schedule_enabled.checked = true;
    f.schedule_start.value = preset === 'week' ? '09:00' : '00:00';
    f.schedule_end.value = preset === 'week' ? '18:00' : '00:00';
    const days = {week:[1,2,3,4,5],weekend:[6,0],daily:[]}[preset];
    for (const o of f.schedule_days) o.checked = !days.length || days.includes(Number(o.value));
  };
}
function setupSchedule(form) {
  const select = form.querySelector('.schedule-from');
  const scheduled = snapshot.config.rules.filter(r => r.schedule);
  select.hidden = !scheduled.length;
  select.replaceChildren(new Option('Скопировать расписание…',''),...scheduled.map(r=>new Option(r.name+' · '+scheduleSummary(r.schedule),r.id)));
  select.onchange = () => {
    const source = scheduled.find(r=>r.id===select.value);
    if (source) editRuleSchedule(source.schedule,form);
    select.value = '';
  };
}
function checkRuleSchedule(rule,schedule) {
  if (!schedule) return;
  if (!schedule.days.length) throw new Error('Выберите хотя бы один день недели.');
  if (rule.fast_path) throw new Error(rule.name+' — для расписания отключите ускорение в дополнительных параметрах.');
  if (schedule.reset_states && (rule.action !== 'accept' || !snapshot.config.stateful)) throw new Error(rule.name+' — сброс состояний доступен только для разрешения с контролем состояний.');
  if (!schedule.timezone || schedule.start_minute === schedule.end_minute) throw new Error('Проверьте часовой пояс и границы времени.');
  if (schedule.expires && schedule.not_before && Date.parse(schedule.expires) <= Date.parse(schedule.not_before)) throw new Error('Окончание доступа должно быть позже начала.');
}

function chosenRules() {
  return snapshot.config.rules.filter(r => ruleView.selected.has(r.id));
}
function openBatch(kind,rules = chosenRules()) {
  if (!rules.length) return;
  const dialog = $('rule-batch');
  const fields = batchForm.elements;
  const version = editVersion, revision = snapshot.revision;
  const titles = {groups:'Группы правил',separator:'Разделитель',schedule:'Общее расписание'};
  batchForm.reset();
  for (const key of Object.keys(titles)) {
    const block = $('batch-'+key);
    block.hidden = block.disabled = key !== kind;
  }
  $('rule-batch-title').textContent = titles[kind]+' · '+rules.length;
  $('batch-note').textContent = rules.slice(0,4).map(r=>r.name).join(', ')+(rules.length>4 ? '…' : '');
  $('batch-error').textContent = '';
  if (kind === 'groups') groupChoices(batchForm);
  if (kind === 'separator') fields.separator.value = rules[0].separator || '';
  if (kind === 'schedule') {
    setupSchedule(batchForm);
    const first = rules.find(r=>r.schedule);
    editRuleSchedule(first?.schedule,batchForm);
    if (!first) fields.schedule_enabled.checked = true;
    $('batch-note').textContent += '. Расписание заменит прежнее у всех выбранных правил. Снимите флажок, чтобы убрать расписание.';
  }
  batchForm.onsubmit = e => {
    e.preventDefault();
    try {
      if (!snapshot || snapshot.revision !== revision || editVersion !== version)
        throw new Error('Черновик изменился. Откройте настройки заново.');
      // Prepare every replacement before modifying even the first row.
      if (kind === 'groups') {
        const groups = parseGroups(fields.groups.value), mode = fields.mode.value;
        if (!groups.length && mode !== 'set') throw new Error('Введите название или выберите группу.');
        const updates = rules.map(r => {
          const old = r.groups || [];
          if (mode === 'add') return parseGroups([...old,...groups].join(','));
          if (mode === 'remove') return old.filter(g=>!groups.some(item=>item.toLowerCase()===g.toLowerCase()));
          return groups.slice();
        });
        rules.forEach((r,i) => { r.groups = updates[i]; });
      } else if (kind === 'separator') {
        rules[0].separator = fields.separator.value.trim();
      } else {
        const schedule = readRuleSchedule(batchForm);
        for (const rule of rules) checkRuleSchedule(rule,schedule);
        for (const rule of rules) rule.schedule = structuredClone(schedule);
      }
    } catch (error) {
      $('batch-error').textContent = error.message;
      return;
    }
    dialog.close();
    markDirty();
    renderRules();
  };
  dialog.showModal();
  dialog.scrollTop = 0;
}
for (const key of ['groups','separator','schedule']) $('bulk-'+key).onclick = () => openBatch(key);
$('bulk-copy').onclick = () => {
  const selected = chosenRules();
  if (!selected.length) return;
  if (snapshot.config.rules.length + selected.length > 10000) return message('Лимит политики — 10 000 правил.');
  const copies = selected.map(rule => ({
    ...structuredClone(rule),id:crypto.randomUUID(),enabled:false,separator:'',
    name:[...rule.name].slice(0,45).join('')+' (копия)'
  }));
  snapshot.config.rules.push(...copies);
  markDirty();
  renderRules();
  revealRule(copies[0].id);
  message('Копии добавлены в конец списка и выключены. Проверьте их перед включением.');
};

// A snapshot is meaningful only for the exact confirmed policy. A failed
// read or pending change must not turn a missing counter into a zero.
let hitSample = null, hitRequest = 0, hitKey = '', hitError = '', hitLoading = false;
function resetHits() {
  hitSample = null;
  hitKey = hitError = ruleView.usage = '';
  hitLoading = false;
  hitRequest++;
}
function hitReason() {
  if (!snapshot || !firewallState?.enabled) return 'Для статистики нужен Linux-агент.';
  if (firewallState.pending) return 'Ожидается подтверждение или откат.';
  if (dirty || snapshot.revision !== firewallState.confirmed_revision) return 'Статистика доступна для подтверждённой ревизии без правок.';
  return '';
}
function syncHitState() {
  const key = hitReason() || String(snapshot.revision);
  if (key === hitKey) return;
  const filtered = ruleView.usage;
  resetHits();
  hitKey = key;
  if (!snapshot) return;
  if (filtered) renderRuleTable(); else repaintHits();
  if (!hitReason() && !$('page-firewall').hidden) void refreshHits();
}
function ruleHit(rule) {
  if (!rule.enabled || hitReason() || hitSample?.revision !== snapshot.revision) return;
  if (Object.hasOwn(hitSample.counters,rule.id)) return hitSample.counters[rule.id];
}
function matchesHits(rule) {
  const hit = ruleHit(rule);
  return hit && (ruleView.usage === 'unused' ? hit.packets === '0' : hit.packets !== '0');
}
function paintHit(cell,rule) {
  const hit = ruleHit(rule);
  cell.textContent = '—';
  cell.title = rule.enabled ? 'Нет данных. Если политика загружена до dev.24, примените её повторно с подтверждением.' : 'Правило выключено';
  if (!hit) return;
  const packets = BigInt(hit.packets).toLocaleString('ru-RU');
  const bytes = BigInt(hit.bytes).toLocaleString('ru-RU');
  cell.textContent = packets;
  cell.append(node('small',dataUnits.size(hit.bytes)));
  cell.title = 'С загрузки таблицы nftables. Пакеты — '+packets+', байты — '+bytes+'. Ускоренный трафик может обходить правило.';
}
function updateHitsToolbar() {
  const reason = hitReason();
  const totals = {used:0,unused:0};
  let missing = 0;
  if (hitSample && !reason) {
    for (const rule of snapshot.config.rules) {
      if (!rule.enabled || !inRuleScope(rule)) continue;
      const hit = ruleHit(rule);
      if (!hit) missing++;
      else if (hit.packets === '0') totals.unused++;
      else totals.used++;
    }
  }
  const available = totals.used + totals.unused > 0;
  for (const button of $('rule-usage').children) {
    const key = button.dataset.usage;
    button.setAttribute('aria-pressed',String((ruleView.usage || '') === key));
    button.disabled = !!key && (!available || hitLoading);
    if (key) button.textContent = (key==='used'?'Есть трафик':'Без срабатываний')+(available?' · '+totals[key]:'');
  }
  $('hits-refresh').disabled = !!reason || hitLoading;
  let info = reason || hitError;
  if (!info && hitLoading) info = 'Читаем счётчики…';
  if (!info && hitSample) {
    info = 'С загрузки таблицы · замер '+new Date(hitSample.sampled_at).toLocaleString('ru-RU');
    if (missing > 0) info += ' · Без данных — '+missing;
    if (ruleView.usage === 'unused') info = 'Ноль с загрузки таблицы. Проверьте расписание перед отключением.';
  }
  $('hits-status').textContent = info;
}
function repaintHits() {
  const byID = new Map(snapshot.config.rules.map(r=>[r.id,r]));
  for (const row of $('rules').querySelectorAll('tr[data-rule-id]')) {
    const rule = byID.get(row.dataset.ruleId);
    if (rule) paintHit(row.querySelector('.rule-hit'),rule);
  }
  updateHitsToolbar();
}
async function refreshHits() {
  if (!snapshot || !isAdmin() || hitLoading) return;
  if (hitReason()) { syncHitState(); repaintHits(); return; }
  const account = currentAccount, request = ++hitRequest;
  hitLoading = true;
  hitError = '';
  updateHitsToolbar();
  try {
    const data = await api('/policy/hits');
    if (request !== hitRequest || account !== currentAccount) return;
    if (hitReason() || data.revision !== snapshot.revision || !data.counters) throw new Error('Ревизия изменилась. Обновите данные.');
    hitSample = data;
  } catch (error) {
    if (request !== hitRequest || account !== currentAccount) return;
    hitSample = null;
    hitError = error.message;
  } finally {
    if (request === hitRequest && account === currentAccount) {
      hitLoading = false;
      if (ruleView.usage) {
        if (!hitSample || !Object.keys(hitSample.counters).length) ruleView.usage = '';
        renderRuleTable();
      } else repaintHits();
    }
  }
}
$('hits-refresh').onclick = refreshHits;
for (const button of $('rule-usage').children) button.onclick = () => {
  ruleView.usage = button.dataset.usage;
  changeRuleFilter();
};
