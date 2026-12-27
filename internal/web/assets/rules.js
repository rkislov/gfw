'use strict';

function iconButton(icon,label,fn,disabled = false) {
  const button = node('button','','icon-btn');
  button.type = 'button';
  button.title = label;
  button.setAttribute('aria-label',label);
  button.disabled = disabled;
  button.append(uiIcon(icon));
  button.onclick = fn;
  return button;
}

const directionFilter = $('rule-direction');
for (const kind of ['input','forward','output']) {
  const button = node('button');
  button.type = 'button';
  button.title = directions[kind];
  button.setAttribute('aria-label',button.title);
  button.dataset.filter = kind;
  button.append(directionIcon(kind));
  button.onclick = () => {
    directionFilter.value = directionFilter.value === kind ? '' : kind;
    changeRuleFilter();
  };
  $('direction-filter').append(button);
}
const ruleView = {zone:'',usage:'',page:1,selected:new Set(),drag:null};
const ruleVerdicts = {accept:'Разрешить',drop:'Блокировать',reject:'Отклонить'};
const ruleFilters = ['rule-interface','rule-search','rule-status','rule-direction','rule-time','rule-group'];

function resetRuleTable() {
  resetHits();
  ruleView.zone = '';
  ruleView.page = 1;
  ruleView.selected.clear();
  for (const id of ruleFilters) $(id).value = '';
  for (const id of ['rules','rules-before','rules-after','rule-interface']) $(id).replaceChildren();
  $('rule-tabs').replaceChildren();
  for (const add of document.querySelectorAll('[data-new]')) add.disabled = true;
  $('rule-bulk').hidden = true;
  $('rule-add').disabled = true;
}
function ruleZone(r) {
  return r.chain === 'output' ? r.destination_zone : r.source_zone;
}
function ruleMatches(r) {
  return (!ruleView.usage || matchesHits(r)) && inRuleScope(r);
}
function inRuleScope(r) {
  const zone = ruleZone(r);
  const iface = $('rule-interface').value;
  if (iface && zone && !snapshot.config.zones.some(z => z.id === zone && z.interfaces?.includes(iface))) return false;
  if (ruleView.zone && (ruleView.zone === '*' ? !!zone : zone !== ruleView.zone)) return false;
  const direction = $('rule-direction').value, status = $('rule-status').value;
  if (direction && r.chain !== direction || status && r.enabled !== (status === 'on')) return false;
  const group = $('rule-group').value, scheduled = $('rule-time').value;
  if (group && !(r.groups || []).includes(group)) return false;
  if (scheduled && !!r.schedule !== (scheduled === 'yes')) return false;
  const q = $('rule-search').value.trim().toLowerCase();
  if (!q) return true;
  const c = snapshot.config;
  const service = r.service && c.service_groups.find(x => x.id === r.service);
  const values = [r.name,r.groups,r.separator,r.id,r.family,ruleVerdicts[r.action],directions[r.chain],policyRuleAddresses(r),
    policyRuleService(r),service?.protocol,service?.ports,inspectionSummary(r.inspection),r.l7 && "nDPI L7 "+JSON.stringify(r.l7.groups),r.https && 'HTTPS '+inspectionSummary(r.https),r.https?.bypass];
  for (const id of [r.source_group,r.destination_group]) {
    if (id) values.push(c.address_groups.find(x => x.id === id)?.networks);
  }
  return values.join(' ').toLowerCase().includes(q);
}
function changeRuleFilter(zone = ruleView.zone) {
  ruleView.zone = $('rule-interface').value ? '' : zone;
  ruleView.page = 1;
  renderRuleTable();
}
for (const id of [...ruleFilters,'rule-size']) $(id).oninput = () => changeRuleFilter();
$('rule-clear').onclick = () => {
  for (const id of ruleFilters) $(id).value = '';
  ruleView.usage = '';
  changeRuleFilter('');
};
$('rule-prev').onclick = () => { ruleView.page--; renderRuleTable(); };
$('rule-next').onclick = () => { ruleView.page++; renderRuleTable(); };

function revealRule(id) {
  const rules = snapshot.config.rules;
  if (!rules.some(r => r.id === id && ruleMatches(r))) $('rule-clear').click();
  const index = rules.filter(ruleMatches).findIndex(r => r.id === id);
  ruleView.page = 1 + Math.floor(index / Number($('rule-size').value));
  renderRuleTable();
  const row = Array.from($('rules').rows).find(tr => tr.dataset.ruleId === id);
  row?.scrollIntoView({block:'nearest'});
  row?.classList.add('just-edited');
}

function openRule(rule, copy = false) {
  const form = $('rule-form'), fields = form.elements;
  form.reset();
  routingUI.gateways(rule?.gateway);
  layer7.edit(rule?.l7);
  ruleInspectionState=null;
  fields.id.value = '';
  fields.action.value = 'accept';
  $('rule-error').textContent = '';
  $('schedule-details').open = !!rule?.schedule;
  form.querySelector('details:not(#schedule-details)').open = !!(rule?.limits || rule?.fast_path || rule?.log_required);
  setupSchedule(form);
  editRuleSchedule(rule?.schedule);
  editRuleLimits(rule?.limits);
  if (rule) {
    for (const [k,v] of Object.entries(rule)) if (fields.namedItem(k)) fields.namedItem(k).value = v;
    fields.destination_port.value = rule.destination_port || '';
    fields.flow_policy.value = rule.fast_path ? 'fast' : rule.log_required ? 'required' : 'normal';
    if (copy) {
      fields.id.value = '';
      fields.name.value = (rule.name + ' (копия)').slice(0,100);
    }
  } else {
    fields.chain.value = $('rule-direction').value || 'forward';
    const iface = $('rule-interface').value;
    const zone = iface ? snapshot.config.zones.find(z => z.interfaces?.includes(iface))?.id :
      ruleView.zone === '*' ? '' : ruleView.zone;
    if (iface && !zone) return message('Сначала назначьте интерфейс зоне в разделе «Объекты → Зоны сети».');
    fields[fields.chain.value === 'output' ? 'destination_zone' : 'source_zone'].value = zone;
  }
  fields.groups.value = (rule?.groups || ($('rule-group').value ? [$('rule-group').value] : [])).join(', ');
  fields.separator.value = copy ? '' : rule?.separator || '';
  fields.source_invert.checked=!!rule?.source_invert;
  fields.destination_invert.checked=!!rule?.destination_invert;
  if (rule?.https) {
    fields.inspection_mode.value='https';
    fields.https_signatures.value=rule.https.signatures;
    fields.https_files.value=rule.https.files;
    fields.https_bypass.value=(rule.https.bypass||[]).join('\n');
  }
  if (rule?.inspection) {
    const {signatures,files}=rule.inspection;
    fields.inspection_mode.value=signatures==='off' && files==='off'?'off':'custom';
    fields.inspection_signatures.value=signatures;
    fields.inspection_files.value=files;
  }
  groupChoices(form);
  $('rule-enabled').checked = rule?.enabled ?? true;
  $('editor-title').textContent = copy ? 'Копия правила' : rule ? 'Изменить правило' : 'Новое правило';
  form.querySelector('[type="submit"]').textContent = 'Внести в черновик';
  syncRuleForm();
  $('rule-editor').showModal();
  $('rule-editor').scrollTop = 0;
  fields.name.focus();
  void api('/ids/state').then(state=>{
    if (!$('rule-editor').open || $('app').hidden) return;
    ruleInspectionState=state;
    syncRuleForm();
  }).catch(()=>{});

}
$('rule-add').onclick = () => openRule();
$('rule-reset').onclick = () => $('rule-editor').close();

function modifyRules(ids, action) {
  const rules = snapshot.config.rules;
  if (action === 'delete') {
    const names = rules.filter(r => ids.has(r.id)).map(r => r.name);
    if (!confirm('Удалить из черновика (' + names.length + ')?\n' + names.join('\n'))) return;
    snapshot.config.rules = rules.filter(r => !ids.has(r.id));
  } else {
    for (const r of rules) if (ids.has(r.id)) r.enabled = action === 'enable';
  }
  markDirty();
  renderRules();
}
for (const action of ['enable','disable','delete']) {
  $('bulk-' + action).onclick = () => modifyRules(ruleView.selected,action);
}

function moveSelected(target,after=false) {
  const {rules} = snapshot.config;
  const chosen = rules.filter(r => ruleView.selected.has(r.id));
  const rest = rules.filter(r => !ruleView.selected.has(r.id));
  const before = rest.findIndex(r => r.id === target);
  if (!chosen.length || before < 0) return;
  rest.splice(before+Number(after),0,...chosen);
  snapshot.config.rules = rest;
  markDirty();
  revealRule(chosen[0].id);
}

function moveRule(id, target, after) {
  const rules = snapshot.config.rules;
  const from = rules.findIndex(r => r.id === id), dest = rules.findIndex(r => r.id === target);
  if (from < 0 || dest < 0 || from === dest) return;
  const to = dest + Number(after) - Number(from < dest);
  if (from === to) return;
  const [moved] = rules.splice(from,1);
  rules.splice(to,0,moved);
  markDirty();
  revealRule(id);
}
function wireDrag(row,handle,id) {
  handle.draggable = true;
  handle.title = 'Перетащить правило';
  handle.ondragstart = event => {
    ruleView.drag = id;
    event.dataTransfer.setData('text/plain',id);
    event.dataTransfer.effectAllowed = 'move';
    row.classList.add('dragging');
  };
  function clear() { row.classList.remove('insert-before','insert-after'); }
  handle.ondragend = () => {
    ruleView.drag = null;
    row.classList.remove('dragging');
    for (const tr of $('rules').rows) tr.classList.remove('insert-before','insert-after');
  };
  const after = e => e.clientY > row.getBoundingClientRect().top + row.offsetHeight / 2;
  row.ondragover = e => {
    if (!ruleView.drag || ruleView.drag === id || (ruleView.selected.has(ruleView.drag) && ruleView.selected.has(id))) return;
    e.preventDefault();
    clear();
    row.classList.add(after(e) ? 'insert-after' : 'insert-before');
  };
  row.ondragleave = e => { if (!row.contains(e.relatedTarget)) clear(); };
  row.ondrop = e => {
    if (!ruleView.drag) return;
    e.preventDefault();
    clear();
    if (ruleView.selected.size > 1 && ruleView.selected.has(ruleView.drag)) moveSelected(id,after(e));
    else moveRule(ruleView.drag,id,after(e));
    ruleView.drag = null;
  };
}

function ruleEndpoint(r,side) {
  const c = snapshot.config, zone = r[side+'_zone'], group = r[side+'_group'];
  const local = side === 'source' ? r.chain === 'output' : r.chain === 'input';
  const address = group ? objectName(c.address_groups,group) : r[side];
  const cell = node('td',address || (local ? 'Устройство' : 'Любой'));
  if (r[side+'_invert']) cell.prepend(node('span','НЕ','negated-address'));
  if (zone) cell.prepend(node('strong',objectName(c.zones,zone),'zone-label'));
  if (group) {
    const item = c.address_groups.find(x => x.id === group);
    if (item) cell.title = addressSources.summary(item);
  }
  return cell;
}
function ruleRow(r,i,filtered,pos) {
  const row = node('tr','',r.enabled ? '' : 'inactive');
  row.dataset.ruleId = r.id;
  const box = node('input','');
  box.type = 'checkbox';
  box.setAttribute('aria-label','Выбрать ' + r.name);
  box.onchange = () => {
    if (box.checked) ruleView.selected.add(r.id); else ruleView.selected.delete(r.id);
    updateRuleSelection();
  };
  row.insertCell().append(box);
  const handle = node('span','⠿','drag-handle');
  row.insertCell().append(handle,String(i+1));
  wireDrag(row,handle,r.id);
  const verdict = node('span',ruleVerdicts[r.action],'verdict ' + r.action);
  verdict.prepend(uiIcon(r.action));
  const result = row.insertCell();
  result.append(verdict);
  if(r.access_group)result.append(node('small','Группа портала · '+r.access_group));
  if(r.gateway)result.append(node('small',r.gateway.replace(/^wan:/,'Шлюз · ').replace(/^group:/,'Группа · ')));
  if (!r.enabled) result.append(node('small','Выключено'));
  row.insertCell().append(directionIcon(r.chain));
  const service = snapshot.config.service_groups.find(x => x.id === r.service);
  const protocol = service?.protocol || r.protocol;
  const proto = node('td',protocol === 'any' ? 'Любой' : protocol.toUpperCase().replace('_','/'));
  proto.append(node('small',({any:'IPv4/6',ipv4:'IPv4',ipv6:'IPv6'})[r.family]));
  const port = node('td',service?.name || r.destination_port || 'Любой');
  if (service) port.title = service.ports.join(', ');
  row.append(proto,ruleEndpoint(r,'source'),ruleEndpoint(r,'destination'),port);
  const name = node('button',r.name,'text-link');
  name.onclick = () => openRule(r);
  const description = row.insertCell();
  description.append(name);
  if (r.groups?.length) {
    const tags = node('div','','rule-tags');
    for (const group of r.groups) tags.append(groupButton(group,() => {
      $('rule-group').value = group;
      changeRuleFilter();
    }));
    description.append(tags);
  }
  if (r.schedule) {
    const schedule = node('small',scheduleSummary(r.schedule));
    schedule.dataset.scheduleRule = r.id;
    description.append(schedule);
  }
  const flags = [r.limits && 'Лимиты',r.fast_path && 'Ускорение',r.log_required && 'Журнал',({start:'Журнал · начало',session:'Журнал · начало и завершение',off:'Без журнала правил'})[r.log_mode]].filter(Boolean);
  if (flags.length) description.append(node('small',flags.join(' · ')));
  if (r.l7) description.append(node('small','L7 · '+(r.l7.groups?.map(g=>g.name).join(', ')||'Наблюдение'),'inspection-label'));
  if (r.https) description.append(node('small','HTTPS · '+inspectionSummary(r.https),'inspection-label'));
  if (r.inspection) description.append(node('small',inspectionSummary(r.inspection),'inspection-label'));
  const hit = row.insertCell();
  hit.className = 'rule-hit';
  paintHit(hit,r);
  const controls = node('div','','row-actions');
  const action = (icon,title,handler,disabled) => iconButton(icon,title+' · '+r.name,handler,disabled);
  controls.append(
    action('on',r.enabled ? 'Выключить' : 'Включить',() => modifyRules(new Set([r.id]),r.enabled ? 'disable' : 'enable')),
    action('edit','Изменить',() => openRule(r)),
    action('copy','Копировать',() => openRule(r,true)),
    action('up','Выше',() => moveRule(r.id,filtered[pos-1].id,false),pos === 0),
    action('down','Ниже',() => moveRule(r.id,filtered[pos+1].id,true),pos === filtered.length-1),
    action('log','События',() => { location.hash = 'traffic'; filterTraffic({rule:r.id}); }),
    action('delete','Удалить',() => modifyRules(new Set([r.id]),'delete'))
  );
  const insert = action('up','Перенести выбранные перед этим правилом',() => moveSelected(r.id));
  insert.classList.add('insert-selected');
  controls.prepend(insert);
  row.insertCell().append(controls);
  return row;
}
function updateRuleSelection() {
  const count = ruleView.selected.size;
  $('rule-count').textContent = 'Выбрано ' + count + (count > 1 ? ' · Перетащите за ⠿' : '');
  $('bulk-separator').hidden = count !== 1;
  $('rule-bulk').hidden = !count;
  const boxes = $('rules').querySelectorAll('input');
  $('rules-all').checked = count > 0 && count === boxes.length;
  $('rules-all').indeterminate = count > 0 && count < boxes.length;
  $('rules-all').disabled = !boxes.length;
  for (const box of boxes) {
    const tr = box.closest('tr');
    box.checked = ruleView.selected.has(tr.dataset.ruleId);
    tr.classList.toggle('selected',box.checked);
    tr.querySelector('.insert-selected').hidden = !count || box.checked;
  }
}
$('rules-all').onchange = e => {
  ruleView.selected.clear();
  if (e.target.checked) for (const row of $('rules').querySelectorAll('tr[data-rule-id]')) ruleView.selected.add(row.dataset.ruleId);
  updateRuleSelection();
};
function renderRuleTable() {
  if (!snapshot) return;
  const c = snapshot.config;
  ruleView.selected.clear();
  $('rule-add').disabled = false;
  $('stateful-summary').textContent = c.stateful ? 'Включён контроль состояний. Ответы на разрешённые соединения проходят автоматически.' : 'Контроль состояний отключён.';
  const counts = new Map();
  for (const r of c.rules) {
    const zone = ruleZone(r) || '*';
    counts.set(zone,(counts.get(zone) || 0)+1);
  }
  const tabs = [['','Все правила'],['*','Без привязки'],...c.zones.map(z => [z.id,z.name,(z.interfaces || []).join(', ')])];
  if (!tabs.some(([key]) => key === ruleView.zone)) ruleView.zone = '';
  $('rule-tabs').replaceChildren(...tabs.map(([key,label,info]) => {
    const tab = node('button',label);
    tab.append(node('span',key ? counts.get(key)||0 : c.rules.length));
    tab.title = info || label;
    tab.setAttribute('aria-pressed',String(key === ruleView.zone));
    tab.onclick = () => { $('rule-interface').value = ''; changeRuleFilter(key); };
    return tab;
  }));
  const picker = $('rule-interface'), selected = picker.value;
  const interfaces = new Set([...interfaceNames,...c.zones.flatMap(z => z.interfaces || [])]);
  picker.replaceChildren(new Option('Все интерфейсы',''), ...[...interfaces].map(name => new Option(name,name)));
  if (interfaces.has(selected)) picker.value = selected;
  for (const b of $('direction-filter').children) {
    b.setAttribute('aria-pressed',String(directionFilter.value === b.dataset.filter));
  }
  const group = $('rule-group').value;
  $('rule-group').replaceChildren(new Option('Все группы',''), ...allGroups().map(g=>new Option(g,g)));
  $('rule-group').value = group;
  if ($('rule-group').selectedIndex < 0) $('rule-group').selectedIndex = 0;
  updateHitsToolbar();
  renderSystemRules();
  $('rule-scope').hidden = !ruleView.zone && !picker.value;
  $('rule-scope').textContent = ruleView.zone === '*' ? 'Правила без входной зоны, для исходящих — без выходной зоны.' :
    'Фильтр по входной зоне, для исходящих — по выходной. Правила без привязки тоже могут влиять на трафик. Для проверки приоритета откройте «Все правила».';
  if (picker.value) $('rule-scope').textContent = 'Показаны правила зоны интерфейса и общие правила. Новое правило будет действовать на всю зону.';
  $('rule-clear').hidden = !ruleView.zone && !ruleView.usage && !ruleFilters.some(id => $(id).value);
  const filtered = c.rules.filter(ruleMatches), size = Number($('rule-size').value);
  const pages = Math.max(1,Math.ceil(filtered.length/size));
  ruleView.page = Math.max(1,Math.min(pages,ruleView.page));
  const start = (ruleView.page-1)*size, end = Math.min(start+size,filtered.length);
  const positions = new Map(c.rules.map((r,i) => [r.id,i]));
  const rows = [];
  for (const [i,r] of filtered.slice(start,end).entries()) {
    if (r.separator) rows.push(separatorRow(r));
    rows.push(ruleRow(r,positions.get(r.id),filtered,start+i));
  }
  $('rules').replaceChildren(...rows);
  if (!filtered.length) {
    const cell = $('rules').insertRow().insertCell();
    cell.colSpan = 11;
    cell.className = 'empty';
    cell.textContent = c.rules.length ? 'По этим условиям пользовательских правил нет. Измените фильтр или добавьте правило.' : 'Пользовательских правил пока нет. Нажмите «Добавить», чтобы создать первое.';
  }
  $('rule-columns').replaceChildren();
  tableColumns('rule',$('rules').closest('table'),$('rule-columns'),[0,1,2,5,6,10])();
  $('rules-range').textContent = filtered.length ? (start+1)+'–'+end+' из '+filtered.length : 'Нет пользовательских правил';
  $('rule-page').textContent = ruleView.page + ' / ' + pages;
  $('rule-prev').disabled = ruleView.page === 1;
  $('rule-next').disabled = ruleView.page === pages;
  updateRuleSelection();
  if (firewallState) renderScheduleStates(firewallState);
}

// Separate bodies keep implicit rules out of drag-and-drop, selection and pagination.
function renderSystemRules() {
  const before = $('rules-before'), after = $('rules-after');
  const scope = $('rule-interface').value;
  const zone = snapshot.config.zones.find(z => z.id === ruleView.zone);
  const includes = name => scope ? scope === name : !zone || zone.interfaces?.includes(name);
  const direction = $('rule-direction').value;
  const query = $('rule-search').value.trim().toLowerCase();
  const safety = firewallState?.enabled && firewallState.safety;
  const rows = [[],[]];
  function add(stage, chain, action, iface, proto, port, description) {
    if (direction && direction !== chain || $('rule-status').value === 'off') return;
    if (ruleView.usage || $('rule-group').value || $('rule-time').value === 'yes') return;
    if (iface && !includes(iface)) return;
    const label = iface || scope || zone?.name || 'Любой';
    const values = [directions[chain],proto,chain === 'output' ? 'Устройство' : label,
      chain === 'input' ? 'Устройство' : chain === 'output' ? label : 'Любой',port,description];
    if (query && ![...values,ruleVerdicts[action]].join(' ').toLowerCase().includes(query)) return;
    rows[stage].push({chain,action,values});
  }
  if (safety) {
    for (const chain of ['input','output']) {
      const reply = chain === 'output';
      add(0,chain,'accept','lo','Любой','Любой','Локальный обмен');
      add(0,chain,'accept',safety.lan_interface,'TCP',(reply ? 'из ' : '') + safety.management_port,
        reply ? 'Ответы панели LAN' : 'Панель LAN · anti-lockout');
      add(0,chain,'accept',safety.lan_interface,'ICMPv6','—','Служебный ICMPv6');
    }
  }
  for (const chain of ['input','forward','output']) {
    add(1,chain,chain === 'output' ? 'accept' : 'drop','','Любой','Любой','По умолчанию');
  }
  for (const [index,body] of [before,after].entries()) {
    const key = JSON.stringify(rows[index]);
    if (body.dataset.key === key && body.rows.length === rows[index].length) continue;
    body.dataset.key = key;
    body.replaceChildren();
    for (const {chain,action,values} of rows[index]) {
      const row = body.insertRow();
      row.className = 'implicit-rule';
      const lock = row.insertCell();
      lock.colSpan = 2;
      lock.append(uiIcon('vpn'));
      const label = node('span',ruleVerdicts[action],'verdict ' + action);
      label.prepend(uiIcon(action));
      row.insertCell().append(label);
      row.insertCell().append(directionIcon(chain));
      for (const value of values.slice(1)) row.append(node('td',value));
      row.append(node('td','—','rule-hit'));
      row.append(node('td',index ? 'После правил' : 'До правил'));
      if (values[1] === 'ICMPv6') row.title = 'Обнаружение соседей и маршрутизаторов, сообщения об ошибках IPv6';
    }
  }
}
