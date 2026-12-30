'use strict';

const trafficConfigForm = $('traffic-config');
const trafficSearchForm = $('traffic-search');
const trafficKinds = {vpp:'Выход VPP',packet:'Пакет до фильтрации',l7:'Приложение L7',new: 'Открытие', update: 'Обновление', destroy: 'Закрытие', rule: 'Срабатывание правила', snapshot: 'Активное соединение'};
const trafficActions = {egress:'На выходе VPP',accept: 'Разрешено', drop: 'Отброшено', reject: 'Отклонено'};
const natActions = {snat:'SNAT',dnat:'DNAT',masquerade:'Masquerade'};
const trafficProtocols = {1: 'ICMP', 6: 'TCP', 17: 'UDP', 50: 'ESP', 58: 'ICMPv6', 132: 'SCTP'};
const trafficSystemRules = {'@local':'Подключение к шлюзу до фильтрации', '@quarantine': 'Карантин IP', '@default': 'Блокировка по умолчанию', '@invalid': 'Некорректное состояние'};
let trafficConfigLoaded = false, trafficSession = 0, trafficRequest = 0, trafficPage = 1, trafficHasNext = false;

const trafficNumber = n => Number(n).toLocaleString('ru-RU');
let previousTraffic, trafficPoll=0, activityBusy=false;

function trafficWarning(state) {
  const a=state?.agent;
  if (!a) return '';
  const alerts=[];
  if (state.error || state.agent_error) alerts.push('Ошибка доставки событий');
  if (a.capacity && a.queued >= a.capacity*.8) alerts.push('Заполнено '+Math.floor(100*a.queued/a.capacity)+'% очереди');
  if (a.disk_mib && a.disk_used_bytes >= a.disk_mib*2**20*.8) alerts.push('Диск очереди заполнен на '+Math.floor(100*a.disk_used_bytes/(a.disk_mib*2**20))+'%');
  if (previousTraffic && !state.agent_error) {
    if (a.evicted>previousTraffic.evicted) alerts.push('Вытеснено с прошлой проверки '+trafficNumber(a.evicted-previousTraffic.evicted));
    if (a.lost>previousTraffic.lost) alerts.push('Потери коллектора с прошлой проверки '+trafficNumber(a.lost-previousTraffic.lost));
  }
  if (!state.agent_error && a.audit?.ready) {
    if (a.audit.rejected || a.audit.kernel_drops || a.audit.errors || a.audit.vpp_errors) {
      alerts.push('После запуска агента были ошибки аудита. Проверьте оба направления в журнале доставки');
    }
    if (a.nflog_loss || a.conntrack_loss || a.nflog_invalid || a.buffer_overflow || a.lost) {
      alerts.push('Возможны пропуски в журнале решений МСЭ и соединений');
    }
  }
  if (!state.agent_error) previousTraffic=a;
  return alerts.join(' · ');
}

function queueDuration(seconds) {
  if (seconds === 0) return 'Лимит достигнут';
  if (seconds < 60) return '≈ '+seconds+' с';
  if (seconds < 3600) return '≈ '+Math.floor(seconds/60)+' мин '+seconds%60+' с';
  if (seconds < 86400) return '≈ '+Math.floor(seconds/3600)+' ч '+Math.floor(seconds%3600/60)+' мин';
  return '≈ '+trafficNumber(Math.floor(seconds/86400))+' дн. '+Math.floor(seconds%86400/3600)+' ч';
}

function renderQueueCharts(points,box=$('queue-history'),compact=false) {
  box.replaceChildren();
  if (!points?.length) {
    box.append(node('p','Нет измерений за последние две минуты','text-sm text-slate-500'));
    return;
  }
  const plots=[
    ['Скорость доставки','соб./с',[['input','Вход','#087d76'],['delivered','ClickHouse','#3565bf']]],
    ['Запись пакетов на диск','пак./с',[['original','Прямые','#087d76'],['reply','Ответные','#3565bf'],['egress','Выход VPP','#9952ac']]],
    ['Отказы аудита за интервал','пак.',[['rejected','Отклонено','#b72d51'],['drops','Потери NFQUEUE','#9e5a10']]],
    ['Очередь','соб.',[['depth','На диске и в памяти','#087d76']]],
    ['Возраст старейшего события','с',[['age_ms','На диске','#9e5a10']]],
    ['Потери и вытеснения','соб.',[['losses','За интервал','#b72d51']]]
  ];
  trafficPlots(points,box,compact?plots.slice(0,2):plots,119000,2200,2);
}

function trafficPlots(points,box,plots,span,maxGap,minutes) {
  const valid=points.filter(p=>p.complete!==false);
  if(!valid.length)return;
  const last=points.at(-1), start=last.at_ms-span;
  const svgNode=(tag,attrs)=>{
    const el=document.createElementNS('http://www.w3.org/2000/svg',tag);
    for(const [name,value] of Object.entries(attrs)) el.setAttribute(name,value);
    return el;
  };
  const x=p=>Math.max(0,(p.at_ms-start)*400/span);
  for(const [title,unit,series] of plots) {
    const card=node('div','','queue-plot');
    const chart=svgNode('svg',{viewBox:'0 0 400 72',preserveAspectRatio:'none','aria-hidden':'true'});
    const legend=node('div','','queue-legend');
    const yValue=(p,k)=>k==='age_ms'?p[k]/1000:(p[k]??0);
    const peak=Math.max(0,...valid.flatMap(p=>series.map(([k])=>yValue(p,k))));
    const fmt=v=>trafficNumber(Math.round(v*100)/100);
    const head=node('div','','queue-plot-heading');
    head.append(node('strong',title),node('small','Пик '+fmt(peak)+' '+unit));
    for(const y of [5,36,67]) chart.append(svgNode('path',{d:'M0 '+y+'H400',stroke:'#dce4ee'}));
    for(const [key,name,color] of series) {
      let d='',prev;
      for(const p of points) {
        if(p.complete===false){prev=null;continue;}
        const y=67-62*yValue(p,key)/(peak||1);
        d+=(!prev || p.at_ms-prev.at_ms>maxGap?'M':'L')+x(p).toFixed(1)+' '+y.toFixed(1);
        if(!prev || p.at_ms-prev.at_ms>maxGap || p===last) chart.append(svgNode('circle',{cx:x(p),cy:y,r:2.5,fill:color}));
        prev=p;
      }
      chart.append(svgNode('path',{d,stroke:color,fill:'none','stroke-width':2,'vector-effect':'non-scaling-stroke'}));
      const label=node('span',name+' ');
      label.append(node('b',last.complete===false?'—':fmt(yValue(last,key))+' '+unit));
      label.style.color=color;
      legend.append(label);
    }
    const axis=node('div','','queue-axis');
    axis.append(node('small','−'+minutes+' мин'),node('small','−'+minutes/2+' мин'),node('small',new Date(last.at_ms).toLocaleTimeString('ru-RU')));
    card.append(head,legend,chart,axis);
    box.append(card);
  }
}

async function renderDelivery(state,session,seq) {
  const a=state.agent;
  const connected=state.ready && !state.error;
  const capacity=!state.agent_error && a.capacity;
  $('delivery-state').textContent=state.error ? 'Ошибка доставки' : connected ? 'ClickHouse подключён' : state.config?.url ? 'Подключение…' : 'Отключена';
  $('delivery-write').textContent=Date.parse(state.last_write)>0 ? 'Последняя запись '+new Date(state.last_write).toLocaleTimeString('ru-RU') : 'Нет подтверждённых записей';
  $('delivery-size').textContent=capacity ? trafficNumber(a.queued)+' / '+trafficNumber(capacity) : 'Нет данных';
  $('delivery-load').max=capacity || 1;
  $('delivery-load').value=capacity ? a.queued : 0;
  const metrics=capacity && a.disk_mib;
  const rate=n=>trafficNumber(Math.round(n*100)/100)+' соб./с';
  $('queue-disk').replaceChildren(metrics ? dataUnits.bytes(a.disk_used_bytes,a.disk_mib*2**20) : 'Нет данных');
  $('queue-disk-load').max=metrics ? a.disk_mib*2**20 : 1;
  $('queue-disk-load').value=metrics ? a.disk_used_bytes : 0;
  $('queue-allocated').replaceChildren();
  if(metrics)$('queue-allocated').append('Выделено · ',dataUnits.bytes(a.disk_allocated_bytes));
  if (metrics && a.outage_rows>0) {
    const minutes=Number($('audit-outage').value);
    const rows=Math.ceil(a.outage_rows*minutes/5), bytes=Math.ceil(a.outage_bytes*minutes/5);
    const tight=rows>capacity-a.queued || bytes>a.disk_mib*2**20-a.disk_used_bytes;
    const reserve=node('span','',tight?'block text-amber-700':'block');
    reserve.append('Если ClickHouse недоступен '+minutes+' мин, при текущем потоке потребуется ещё около ',trafficNumber(rows),' событий и ',dataUnits.bytes(bytes),' без учёта индексов.',tight?' Лимита очереди может не хватить.':'');
    $('queue-allocated').append(reserve);
  }
  $('queue-rate').textContent=metrics ? rate(a.write_rate) : 'Нет данных';
  $('queue-ack').textContent=metrics ? 'Подтверждено ClickHouse · '+rate(a.ack_rate) : '';
  $('queue-eta').textContent=!metrics ? 'Нет данных' : a.fill_seconds==null ? 'Очередь не растёт' : queueDuration(a.fill_seconds);
  $('queue-factor').textContent=!metrics ? '' : a.fill_seconds==null ? 'По текущей скорости' : a.fill_limit==='disk' ? 'По объёму на диске' : 'По числу событий';
  renderQueueCharts(capacity && a.history);
  const warning=trafficWarning(state);
  $('delivery-warning').textContent=warning;
  const queue=$('queue-form'),retention=$('retention-form');
  if (!queue.dataset.editing && metrics) {
    queue.elements.limit.value=capacity;
    queue.elements.disk_mib.value=a.disk_mib;
  }
  if (!queue.dataset.busy) queue.querySelector('button').disabled=!metrics;
  let storage;
  if (connected) {
    try { storage=await api('/traffic/storage'); } catch { /* Optional metadata access. */ }
  }
  if (session!==trafficSession || seq!==trafficPoll) return;
  const disk=storage?.disk;
  if(disk)$('delivery-space').replaceChildren('Свободно ',dataUnits.bytes(disk.free_space),' из ',dataUnits.bytes(disk.total_space));
  else $('delivery-space').textContent='Нет данных';
  $('delivery-volume').replaceChildren();
  if(storage)$('delivery-volume').append('Журнал · '+trafficNumber(storage.total_rows)+' строк · ',dataUnits.bytes(storage.total_bytes));
  const low=disk && disk.free_space<=Math.max(disk.total_space*.15,disk.keep_free_space+1073741824);
  $('delivery-warning').textContent=[warning,low && 'Мало места на диске ClickHouse'].filter(Boolean).join(' · ');
  if (!retention.dataset.editing && storage?.retention) {
    for (const k of ['flow_days','rule_days']) retention.elements[k].value=storage.retention[k];
  }
  if (!retention.dataset.busy) retention.querySelector('button').disabled=!storage?.retention;
}

for (const name of ['queue','retention']) {
  const form=$(name+'-form'),note=$(name+'-note');
  form.oninput=()=>{form.dataset.editing='1'; note.textContent='';};
  form.onsubmit=async e=>{
    e.preventDefault();
    if (name==='retention' && !confirm('Изменить срок хранения журнала? ClickHouse сможет удалить события старше указанного срока.')) return;
    const session=trafficSession;
    const data=Object.fromEntries([...new FormData(form)].map(([key,v])=>[key,Number(v)]));
    form.dataset.busy='1';
    form.querySelector('button').disabled=true;
    try {
      await api('/traffic/'+name,{method:'PUT',body:JSON.stringify(data)});
      if (session!==trafficSession) return;
      delete form.dataset.editing;
      note.textContent='Сохранено';
    } catch (err) {
      if (session===trafficSession) note.textContent=err.message;
    } finally {
      delete form.dataset.busy;
      if (session===trafficSession) void refreshTraffic();
    }
  };
}

async function refreshActivity() {
  if (activityBusy || !$('traffic-activity').open || $('page-traffic').hidden || !canView('traffic') || $('app').hidden) return;
  const session=trafficSession;
  activityBusy=true;
  try {
    const stats=await api('/traffic/activity');
    if (session!==trafficSession) return;
    for (const key of ['src','proto']) {
      const rows=stats.filter(r=>r.field===key);
      const chart=$('activity-'+key);
      chart.replaceChildren();
      for (const row of rows) {
        const label=key==='proto' ? trafficProtocols[row.value] || row.value : row.value;
        const b=node('button','');
        b.title='Отобрать события · '+label;
        b.onclick=()=>addTrafficFilter(key,'eq',row.value);
        const bar=node('progress','');
        bar.max=rows[0].events;
        bar.value=row.events;
        bar.setAttribute('aria-hidden','true');
        b.append(node('span',label),bar,node('span',trafficNumber(row.events)));
        chart.append(b);
      }
    }
    $('activity-note').textContent=stats.length ? 'Первые пять · '+new Date().toLocaleTimeString('ru-RU')+' · Выберите строку, чтобы добавить фильтр.' : 'Нет событий';
  } catch(err) {
    if (session===trafficSession) $('activity-note').textContent=err.message;
  } finally { activityBusy=false; }
}
$('traffic-activity').ontoggle=refreshActivity;
setInterval(()=>{
  if (document.hidden || $('app').hidden || !isAdmin()) return;
  if (!$('page-logsettings').hidden) void refreshTraffic();
  if ($('traffic-live').checked && trafficPage===1 && !$('traffic-detail').open && !$('traffic-activity').contains(document.activeElement)) void refreshActivity();
},10000);

async function refreshTraffic() {
  const seq=++trafficPoll;
  const session = trafficSession;
  try {
    const state = await api('/traffic/status');
    if (session !== trafficSession || seq!==trafficPoll) return;
    if (!trafficConfigLoaded && state.config) {
      for (const field of ['url', 'database', 'user', 'native_port']) {
        trafficConfigForm.elements[field].value = state.config[field] || (field === 'database' ? 'default' : '');
      }
      trafficConfigLoaded = true;
    }
    const agent = state.agent;
    const parts = [];
    renderTransitAudit(state);
    void renderDelivery(state,session,seq);
    if (!state.agent_error) {
      parts.push(`conntrack ${agent.conntrack ? 'активен' : 'неактивен'}`, `NFLOG ${agent.nflog ? 'активен' : 'неактивен'}`);
      if (agent.conntrack_loss || agent.nflog_loss) parts.push('Сигналы потерь conntrack / NFLOG '+trafficNumber(agent.conntrack_loss)+' / '+trafficNumber(agent.nflog_loss));
      if (agent.audit) {
        const a = agent.audit;
        parts.push('Обработчик аудита ' + (a.ready ? 'готов' : 'недоступен'),
          'Записано пакетов на диск ' + trafficNumber(a.committed),
          'Прямые / ответные ' + trafficNumber(a.original || 0) + ' / ' + trafficNumber(a.reply || 0),
          'Пакетов в транзакции в среднем ' + (a.batches ? (a.committed/a.batches).toLocaleString('ru-RU',{maximumFractionDigits:1}) : '—'),
          'Отклонено при записи ' + trafficNumber(a.rejected),
          'Потери NFQUEUE аудита ' + trafficNumber(a.kernel_drops),
          'Ошибки аудита ' + trafficNumber(a.errors));
        if (a.vpp_egress || a.vpp_errors || a.vpp_denied) parts.push(
          'На выходе VPP ' + trafficNumber(a.vpp_egress) + ' (отдельный счётчик)',
          'Отброшено ACL модуля GFW '+trafficNumber(a.vpp_denied||0),
          'Ошибки записи VPP ' + trafficNumber(a.vpp_errors));
        for(const [worker,total] of Object.entries(a.workers||{})) parts.push('VPP · поток '+worker+' · '+trafficNumber(total)+' наблюдений');
      }
      if (agent.nflog && !agent.nflog_conntrack) parts.push('NFLOG передаёт адреса и порты');
      parts.push(`Учёт пакетов и байтов ${agent.accounting ? 'включён' : 'выключен'}`);
      parts.push(`Вытеснено за всё время ${trafficNumber(agent.evicted)}`, `Потери коллектора ${agent.lost}`);
      if (agent.conntrack_received != null) parts.push(`Принято conntrack с запуска агента ${trafficNumber(agent.conntrack_received)}`);
      if (agent.buffered) parts.push(`Ожидают записи на диск ${trafficNumber(agent.buffered)}`);
      if (agent.buffer_limit) parts.push(`Пик в памяти с запуска ${trafficNumber(agent.buffer_peak)} из ${trafficNumber(agent.buffer_limit)}`);
      if (agent.buffer_overflow) parts.push(`Потери при переполнении буфера ${trafficNumber(agent.buffer_overflow)}`);
      if (agent.write_retries) parts.push(`Повторов записи в SQLite ${trafficNumber(agent.write_retries)}`);
      if (agent.nflog_received != null) parts.push(`Принято NFLOG с запуска агента ${trafficNumber(agent.nflog_received)}`);
      if (agent.nflog_invalid) parts.push(`Не распознано NFLOG ${trafficNumber(agent.nflog_invalid)}`);
      if (agent.rate_limited != null) parts.push(`Пропущено по лимиту правил ${trafficNumber(agent.rate_limited)}`);
      if (agent.incomplete_snapshots) parts.push(`Неполные снимки ${agent.incomplete_snapshots}`);
      if (agent.oldest_ms) parts.push(`Старейшее событие ${new Date(agent.oldest_ms).toLocaleString('ru-RU')}`);
    }
    if (state.ack_pending && !state.error) parts.push('Ожидается подтверждение от агента');
    if (state.ack_failures) parts.push(`Ошибок подтверждения от агента ${trafficNumber(state.ack_failures)}`);
    $('traffic-status').textContent = parts.join(' · ');
    $('traffic-health-error').textContent = [state.agent_error, agent.error, state.error].filter(Boolean).join(' · ');
  } catch (err) {
    if (session === trafficSession) $('traffic-health-error').textContent = err.message;
  }
}

function trafficEndpoint(ip, port) {
  if (!ip) return '—';
  return port ? `${ip.includes(':') ? '[' + ip + ']' : ip}:${port}` : ip;
}

const trafficFields = {
  ip:'Адрес (оба направления)',src:'Адрес источника',dst:'Адрес назначения',
  port:'Порт (оба направления)',sport:'Порт источника',dport:'Порт назначения',
  rule:'Правило',proto:'Протокол',action:'Действие',direction:'Направление',
  user:'Пользователь портала',application:'Приложение nDPI',category:'Категория nDPI',group:'Группа L7',master:'Базовый протокол L7',
  nat:'NAT',kind:'Событие',event_id:'ID события',flow_id:'ID соединения',trace:'Отпечаток заголовка',packet_id:'ID пакета и связанные решения',kernel_us:'Метка ядра, мкс',device:'Устройство'
};
const trafficChoices = {
  kind:{flow:'Все соединения',...trafficKinds},action:{observed:'До фильтрации',allow:'Разрешено L7',log:'Наблюдение',limit:'Ограничение скорости',...trafficActions,...natActions},proto:trafficProtocols,
  nat:{nat:'Любой NAT',snat:'SNAT · источник',dnat:'DNAT · назначение',masquerade:'Masquerade'},
  direction:{wan:'VPP → WAN',lan:'VPP → LAN',original:'Прямой пакет',reply:'Ответный пакет',input:'Входящий',output:'Исходящий',forward:'Транзит',nat:'Срабатывания NAT'}
};
const trafficOperators = {eq:'равно',ne:'не равно',has:'содержит',lacks:'не содержит'};
const trafficFilters = [];
let trafficDebounce, trafficController, trafficLiveTimer;
function trafficRules() {
  const rules = new Map(Object.entries(trafficSystemRules));
  for (const r of snapshot?.config.rules || []) rules.set(r.id,r.name);
  for (const r of snapshot?.config.nat || []) if (r.type !== 'no_snat') rules.set('@nat-' + r.id,r.name);
  return rules;
}
function fillTrafficChoices() {
  const field = $('traffic-field').value, choices = trafficChoices[field];
  const op = $('traffic-op'), old = op.value;
  op.replaceChildren(...Object.entries(trafficOperators)
    .filter(([key]) => !choices || key === 'eq' || key === 'ne')
    .map(([key,label]) => new Option(label,key)));
  if ([...op.options].some(o => o.value === old)) op.value = old;
  const input = $('traffic-value');
  input.value = '';
  input.hidden = !!choices;
  input.placeholder = field === 'rule' ? 'Выберите правило или введите ID' :
    ['ip','src','dst'].includes(field) ? 'IP-адрес или CIDR' : trafficFields[field];
  $('traffic-choice').hidden = !choices;
  $('traffic-choice').replaceChildren(...Object.entries(choices || {}).map(([key,label]) => new Option(label,key)));
  refreshRuleOptions();
}
function refreshRuleOptions() {
  const list = $('traffic-options');
  list.replaceChildren();
  if ($('traffic-field').value === 'rule') {
    for (const [id,label] of trafficRules()) list.append(new Option(label,id));
  }
}
function drawTrafficFilters() {
  const rules = trafficRules();
  const severalRules = trafficFilters.filter(f => f.field === 'rule' && f.op === 'eq').length > 1;
  $('traffic-chips').replaceChildren(...trafficFilters.map(({field,op,value},index) => {
    const label = field === 'rule' ? rules.get(value) : trafficChoices[field]?.[value];
    const prefix = field === 'rule' && op === 'eq' && severalRules ? 'Одно из правил · ' :
      trafficFields[field] + ' ' + trafficOperators[op] + ' ';
    const chip = node('button',prefix + (label || value),'filter-chip');
    chip.type = 'button';
    chip.title = 'Убрать условие · ' + value;
    chip.append(uiIcon('close'));
    chip.onclick = () => {
      trafficFilters.splice(index,1);
      drawTrafficFilters();
      void searchTraffic(1);
    };
    return chip;
  }));
}
function addTrafficFilter(field,op,value) {
  if (trafficFilters.length >= 32) return message('Допускается до 32 условий.');
  if (!trafficFilters.some(f => f.field === field && f.op === op && f.value === value)) {
    trafficFilters.push({field,op,value});
    drawTrafficFilters();
  }
  void searchTraffic(1);
}
function submitTrafficFilter() {
  const field = $('traffic-field').value, op = $('traffic-op').value;
  const input = trafficChoices[field] ? $('traffic-choice') : $('traffic-value');
  let value = input.value.trim();
  if (!value) return input.focus();
  if (field === 'rule' && ['eq','ne'].includes(op)) {
    const names = [...trafficRules()].filter(([,name]) => name === value);
    if (names.length === 1) value = names[0][0];
  }
  addTrafficFilter(field,op,value);
  $('traffic-value').value = '';
}
function filterTraffic(filters) {
  trafficSearchForm.elements.q.value = '';
  trafficSearchForm.elements.match.value = 'all';
  trafficFilters.length = 0;
  for (const [field,value] of Object.entries(filters)) {
    if (value) trafficFilters.push({field,op:'eq',value:String(value)});
  }
  drawTrafficFilters();
  if (!$('page-traffic').hidden) void searchTraffic(1);
}
function trafficSourceFlag(event) {
  const code=event.src_country;
  if(!/^[A-Z]{2}$/.test(code||''))return '';
  const flag=node('span',String.fromCodePoint(...[...code].map(c=>127397+c.charCodeAt(0))),'source-flag');
  flag.title=new Intl.DisplayNames(['ru'],{type:'region'}).of(code)+' ('+code+')';
  flag.setAttribute('role','img');flag.setAttribute('aria-label',flag.title);
  return flag;
}
// Reverse the conntrack reply tuple to show the packet after translation.
function trafficNAT(event) {
  const changes = {};
  if (!event.nat) return changes;
  if (event.reply_dst && (event.src !== event.reply_dst || event.sport !== event.reply_dport)) {
    changes.src = {type:'snat',ip:event.reply_dst,port:event.reply_dport};
  }
  if (event.reply_src && (event.dst !== event.reply_src || event.dport !== event.reply_sport)) {
    changes.dst = {type:'dnat',ip:event.reply_src,port:event.reply_sport};
  }
  return changes;
}
function trafficNATName(event) {
  if (!event.rule?.startsWith('@nat-')) return '';
  if (event.rule_name) return event.rule_name;
  if (!dirty && snapshot?.revision === event.revision) {
    return snapshot.config.nat?.find(r => '@nat-' + r.id === event.rule)?.name;
  }
}
function packetVolume(packets,bytes) {
  const value=node('span',(packets ?? '—')+' / ');
  value.append(dataUnits.bytes(bytes));
  return value;
}
function trafficDetails(event) {
  const fields = $('traffic-fields');
  const endpoint = trafficEndpoint;
  const types = Object.values(trafficNAT(event)).map(change => change.type.toUpperCase());
  const translation = event.direction === 'nat';
  const nat = translation ? (event.nat ? natActions[event.action] : 'Результат не зафиксирован') : event.nat ? types.join(' + ') || 'Есть, тип неизвестен' :
    event.kind === 'rule' ? 'На этом этапе не зафиксирован' : 'Нет';
  const reply = event.reply_src && event.reply_dst;
  fields.replaceChildren();
  const values = [
    ['Время',new Date(event.at_ms).toLocaleString('ru-RU')],['Устройство',event.device],
    ['Событие',trafficKinds[event.kind] || event.kind],['Действие',trafficChoices.action[event.action] || event.action],
    ['Направление',directionIcon(translation ? 'redirect' : event.direction)],['Протокол',trafficProtocols[event.proto] || event.proto],
    ['Источник',endpoint(event.src,event.sport)],['Назначение',endpoint(event.dst,event.dport)],
    ['NAT',nat],
    ...(event.nat && reply ? [['После NAT',endpoint(event.reply_dst,event.reply_dport)+' → '+endpoint(event.reply_src,event.reply_sport)]] : []),
    ['Ответ',reply ? endpoint(event.reply_src,event.reply_sport)+' → '+endpoint(event.reply_dst,event.reply_dport) : '—'],
    ['Вход / выход (индексы)',(event.in_ifindex || '—') + ' / ' + (event.out_ifindex || '—')],
    ['Пакеты / объём',packetVolume(event.packets,event.bytes)],
    ['Ответ, пакеты / объём',packetVolume(event.reply_packets,event.reply_bytes)],
    ...(event.rule?.startsWith('@nat-') ? [['Правило NAT',trafficNATName(event)]] : []),
    ...(event.kind==='l7' ? [['Пользователь',event.user||'—'],['Приложение',event.application],['Базовый протокол',event.master],['Категория',event.category],['Группа',event.group]] : []),
    ...(event.packet_id ? [['ID пакета',event.packet_id]] : []),
    ...(event.packet_candidate ? [['Возможная связь с пакетом',event.packet_candidate]] : []),
    ...(event.trace ? [['Отпечаток заголовка',event.trace]] : []),
    ...(event.queue_id_plus_one ? [['ID ядра NFQUEUE',String(event.queue_id_plus_one-1)]] : []),
    ...(event.audit_ticket ? [['Номер пакета FORWARD',String(event.audit_ticket)]] : []),
    ...(event.kernel_us ? [['Метка ядра, мкс',String(event.kernel_us)]] : []),
    ['ID правила',event.rule],['Ревизия',event.revision],['ID соединения',event.flow_id],['ID события',event.event_id]
  ];
  for (const [label,value] of values) {
    const item = node('div');
    const content = node('span');
    if (label === 'Источник') content.append(trafficSourceFlag(event));
    content.append(value || '—');
    item.append(node('strong',label),content);
    fields.append(item);
  }
  if ((event.kind === 'rule' && event.src) || (['packet','l7'].includes(event.kind) && event.flow_id)) {
    const byFlow = event.flow_id && (translation || event.kind !== 'rule');
    const related = node('button','Соединения по адресу и порту','control');
    if (byFlow) related.textContent = 'Показать это соединение';
    related.onclick = () => {
      $('traffic-detail').close();
      if (byFlow) filterTraffic({flow_id:event.flow_id});
      else filterTraffic({kind:'flow',ip:event.src,port:event.dport,proto:event.proto,device:event.device});
    };
    fields.append(related);
  }
  if(event.kind==='packet' && event.trace){
    const related=node('button','Показать пакет и связанные решения','control');
    related.type='button';
    related.onclick=()=>{
      $('traffic-detail').close();
      filterTraffic({packet_id:event.event_id});
    };
    fields.append(related,node('small','Для Linux сверяются отпечаток и номер пакета либо отметка времени ядра. Для VPP показана возможная связь по уникальному заголовку, адресам и портам.'));
  }
  if (event.trace) {
    const similar=node('button','Найти совпадающие заголовки','control');
    similar.type='button';
    similar.onclick=()=>{
      $('traffic-detail').close();
      filterTraffic({trace:event.trace,device:event.device});
    };
    fields.append(similar,node('small','У разных пакетов могут совпадать заголовки. Сравните время, направление и ID события.'));
  }
  if (event.kind==='packet' && [6,17].includes(event.proto)) {
    const find=node('button','Сопоставить с Suricata','control');
    const note=node('small','По адресам, портам, протоколу и времени ±2 с в сохранённом журнале. До 100 совпадений.');
    const session=trafficSession;
    find.type='button';
    find.onclick=async()=>{
      find.disabled=true;
      try {
        const params=new URLSearchParams({at_ms:event.at_ms,src:event.src,dst:event.dst,sport:event.sport||0,dport:event.dport||0,proto:trafficProtocols[event.proto]});
        const alerts=await api('/ids/alerts?'+params);
        if(session!==trafficSession || !note.isConnected)return;
        const matches=alerts.filter(a=>Math.abs(Date.parse(a.at)-event.at_ms)<=2000 &&
          a.protocol?.toUpperCase()===trafficProtocols[event.proto] &&
          ((a.src===event.src && a.dst===event.dst && a.src_port===event.sport && a.dst_port===event.dport) ||
           (a.src===event.dst && a.dst===event.src && a.src_port===event.dport && a.dst_port===event.sport)));
        const origin=event.packet_id||event.event_id;
        note.textContent=matches.length ? 'Пакет '+origin+' · возможные события соединения без общего ID EVE · '+matches.sort((a,b)=>Math.abs(Date.parse(a.at)-event.at_ms)-Math.abs(Date.parse(b.at)-event.at_ms)).map(a=>{
          const delta=Date.parse(a.at)-event.at_ms;
          return 'SID '+a.sid+' · '+a.action+' · '+(a.src===event.src&&a.src_port===event.sport?'совпадает направление':'обратное направление')+' · '+(delta>0?'+':'')+delta+' мс';
        }).join(', ') :
          'В сохранённом журнале совпадений нет. По этому результату нельзя судить о прохождении IPS.';
      } catch(e){note.textContent=e.message;}
      finally {find.disabled=false;}
    };
    fields.append(find,note);
  }
  $('traffic-detail').showModal();
}
function trafficRow(event) {
  const row = node('tr');
  const filter = (field,value,label) => {
    if (!value) return '—';
    const b = node('button',label || value,'text-link');
    b.type = 'button';
    b.title = 'Добавить условие · ' + trafficFields[field] + ' · ' + value;
    b.onclick = () => addTrafficFilter(field,'eq',String(value));
    return b;
  };
  row.append(node('td',new Date(event.at_ms).toLocaleString('ru-RU')));
  const kind = node('span',event.kind==='destroy' ? trafficKinds.destroy : trafficActions[event.action] || trafficKinds[event.kind] || event.kind,'verdict');
  const translation = event.direction === 'nat' && Object.hasOwn(natActions,event.action);
  if (event.kind==='vpp' && event.action==='drop') {
    kind.textContent='Запрет VPP';
    kind.classList.add('drop');
    kind.prepend(uiIcon('drop'));
  } else if (event.kind==='l7') {
    kind.replaceChildren(filter('application',event.application,'L7 · '+event.application),node('small',[trafficChoices.action[event.action],event.category,event.group].filter(Boolean).join(' · ')));
  } else if (translation) {
    const button = filter('action',event.action,natActions[event.action]);
    button.classList.add('traffic-nat',event.action);
    kind.replaceChildren(button);
    if (!event.nat) kind.append(node('small','Нет результата'));
  } else if (Object.hasOwn(trafficActions,event.action)) {
    kind.classList.add(event.action);
    kind.prepend(uiIcon(event.action));
  }
  const changes = trafficNAT(event);
  const badge = type => {
    const button = filter('nat',type,type.toUpperCase());
    button.classList.add('traffic-nat',type);
    button.title = 'Отобрать события · ' + trafficChoices.nat[type];
    return button;
  };
  if (event.nat && !changes.src && !changes.dst) kind.append(badge('nat'));
  row.insertCell().append(kind);
  row.insertCell().append(directionIcon(event.rule?.startsWith('@nat-') ? 'redirect' : event.direction));
  row.insertCell().append(filter('proto',event.proto,trafficProtocols[event.proto]));
  function appendEndpoint(cell,ip,port,ipField,portField) {
    cell.append(filter(ipField,ip,ip?.includes(':') && port ? '['+ip+']' : ip));
    if (port) {
      const button=filter(portField,port);
      button.classList.add('traffic-port');
      cell.append(':',button);
    }
  }
  for (const [field,port] of [['src','sport'],['dst','dport']]) {
    const cell = row.insertCell(), change = changes[field];
    if (change && !translation) cell.append(badge(change.type),' ');
    if (field === 'src') cell.append(trafficSourceFlag(event));
    appendEndpoint(cell,event[field],event[port],field,port);
    if (change) {
      cell.append(' → ');
      appendEndpoint(cell,change.ip,change.port,'ip','port');
    }
  }
  const rule = row.insertCell();
  if (event.kind==='vpp' && event.rule) {
    const title = event.rule==='@default' ? 'Запрет по умолчанию' : event.rule==='@unsupported' ? 'Неподдерживаемый пакет' : event.rule==='@state' ? 'Нет состояния для ответа' : event.rule==='@clock' ? 'Ошибка часов VPP' : event.rule;
    rule.append(filter('rule',event.rule,'VPP · '+title));
  } else if (event.rule) {
    const current = !dirty && snapshot?.revision === event.revision;
    const limit = /^lim-([ncs])-(.+)$/.exec(event.rule);
    const id = limit ? limit[2] : event.rule;
    const name = current && snapshot.config.rules.find(r => r.id === id)?.name;
    const nat = trafficNATName(event);
    const label = limit ? 'Лимит ' + ({n:'новых соединений',c:'состояний',s:'TCP SYN'}[limit[1]]) + ' · ' + (name || id) :
      name || nat || trafficSystemRules[id] || (id.startsWith('@feed-') ? 'Security Feed' : id);
    rule.append(filter('rule',event.rule,label));
  } else rule.append(filter('flow_id',event.flow_id));
  row.insertCell().append(iconButton('info','Сведения о событии',() => trafficDetails(event)));
  return row;
}
function stopTrafficSearch() {
  clearTimeout(trafficLiveTimer);
  clearTimeout(trafficDebounce);
  trafficRequest++;
  trafficController?.abort();
}
function scheduleLiveTraffic() {
  clearTimeout(trafficLiveTimer);
  if (!$('traffic-live').checked || trafficPage !== 1 || $('page-traffic').hidden || $('app').hidden) return;
  trafficLiveTimer = setTimeout(() => {
    if (document.hidden || $('traffic-detail').open || $('traffic-rows').contains(document.activeElement)) {
      scheduleLiveTraffic();
    } else void searchTraffic(1,true);
  },5000);
}
async function searchTraffic(page = trafficPage, background = false) {
  stopTrafficSearch();
  if ($('page-traffic').hidden || !canView('traffic') || $('app').hidden) return;
  trafficPage = page;
  const request = trafficRequest;
  const query = new URLSearchParams(new FormData(trafficSearchForm));
  const q = query.get('q').trim().toLowerCase();
  if (q && !Object.hasOwn(trafficChoices.nat,q)) {
    const ids = [...trafficRules()].filter(([,label]) => label.toLowerCase().includes(q));
    if (ids.length > 64) {
      $('traffic-results-note').textContent = 'Совпало больше 64 названий правил. Уточните поиск.';
      $('traffic-pagination').hidden = $('traffic-results').hidden = true;
      return;
    }
    for (const [id] of ids) query.append('q_rule',id);
  }
  for (const {field,op,value} of trafficFilters) {
    if (field === 'rule' && op === 'eq' && query.get('match') === 'all') query.append('rule',value);
    else query.append('filter',field+':'+op+':'+value);
  }
  query.set('page',String(page));
  if (!background) {
    $('traffic-results-note').textContent = 'Поиск…';
    $('traffic-pagination').hidden = $('traffic-results').hidden = true;
  }
  trafficController = new AbortController();
  try {
    const events = await api('/traffic/events?' + query,{signal:trafficController.signal});
    if (request !== trafficRequest) return;
    trafficHasNext = events.length > 100 && page < 10000;
    const visible = events.slice(0,100);
    $('traffic-rows').replaceChildren(...visible.map(trafficRow));
    $('traffic-columns').replaceChildren();
    tableColumns('traffic',$('traffic-rows').closest('table'),$('traffic-columns'),[0,4,5,7])();
    $('traffic-results').hidden = !visible.length;
    $('traffic-results-note').textContent = (visible.length ? 'Событий на странице · ' + visible.length : 'Нет событий') +
      ' · ' + new Date().toLocaleTimeString('ru-RU') + (page > 1 ? ' · автообновление приостановлено' : '');
    $('traffic-pagination').hidden = !visible.length && page === 1;
    $('traffic-prev').disabled = page <= 1;
    $('traffic-next').disabled = !trafficHasNext;
    $('traffic-page-label').textContent = 'Страница ' + page;
  } catch (err) {
    if (request === trafficRequest) $('traffic-results-note').textContent = err.message;
  } finally {
    if (request === trafficRequest) scheduleLiveTraffic();
  }
}
for (const [key,label] of Object.entries(trafficFields)) $('traffic-field').append(new Option(label,key));
$('traffic-field').onchange = fillTrafficChoices;
fillTrafficChoices();
$('traffic-add').onclick = submitTrafficFilter;
$('traffic-live').onchange = () => {
  if ($('traffic-live').checked) void searchTraffic(1);
  else clearTimeout(trafficLiveTimer);
};
for (const key of ['hours','match']) trafficSearchForm.elements[key].onchange = () => void searchTraffic(1);
trafficSearchForm.elements.q.oninput = () => {
  stopTrafficSearch();
  trafficDebounce = setTimeout(() => void searchTraffic(1),350);
};
$('traffic-value').onkeydown = event => {
  if (event.key === 'Enter') { event.preventDefault(); submitTrafficFilter(); }
};
$('traffic-clear').onclick = () => {
  const {hours} = trafficSearchForm.elements, period = hours.value, live = $('traffic-live').checked;
  trafficSearchForm.reset();
  hours.value = period;
  $('traffic-live').checked = live;
  fillTrafficChoices();
  void searchTraffic(1);
};

function resetTraffic() {
  resetConnections();
  trafficSession++;
  $('audit-auto').checked=false;
  clearInterval(auditTimer);
  $('audit-path').textContent='';
  renderTransitAudit({});
  $('audit-history').replaceChildren();
  $('audit-history-panel').hidden=true;
  $('traffic-check-result').textContent='';
  $('audit-segment').replaceChildren();
  $('audit-outage').value='5';
  $('audit-verify').disabled=true;
  previousTraffic=null;
  $('queue-history').replaceChildren();
  for (const id of ['queue-form','retention-form']) {
    $(id).reset();
    delete $(id).dataset.editing;
    $(id).querySelector('button').disabled=true;
  }
  $('traffic-activity').open=false;
  for (const id of ['delivery-warning','delivery-state','delivery-space','delivery-size','delivery-volume','delivery-write','queue-disk','queue-allocated','queue-rate','queue-ack','queue-factor','queue-eta','queue-note','retention-note','activity-src','activity-proto','activity-note']) $(id).replaceChildren();
  $('queue-disk-load').value=$('delivery-load').value=0;
  trafficConfigLoaded = false;
  trafficConfigForm.reset();
  trafficSearchForm.reset();
  fillTrafficChoices();
  trafficPage = 1;
  trafficHasNext = false;
  for (const id of ['traffic-status', 'traffic-health-error', 'traffic-config-note', 'traffic-rows']) $(id).replaceChildren();
}

$('traffic-refresh').addEventListener('click', refreshTraffic);
trafficSearchForm.addEventListener('submit', event => {
  event.preventDefault();
  void searchTraffic(1);
});
trafficSearchForm.addEventListener('reset', () => {
  stopTrafficSearch();
  trafficFilters.length = 0;
  $('traffic-chips').replaceChildren();
  $('traffic-fields').replaceChildren();
  $('traffic-detail').close();
  trafficPage = 1;
  trafficHasNext = false;
  $('traffic-results').hidden = true;
  $('traffic-pagination').hidden = true;
  $('traffic-results-note').textContent = 'Задайте фильтры и нажмите «Найти».';
});
$('traffic-prev').addEventListener('click', () => { if (trafficPage > 1) void searchTraffic(trafficPage - 1); });
$('traffic-next').addEventListener('click', () => { if (trafficHasNext) void searchTraffic(trafficPage + 1); });
trafficConfigForm.addEventListener('submit', async event => {
  event.preventDefault();
  const button = event.submitter;
  const session = trafficSession;
  button.disabled = true;
  try {
    const config = Object.fromEntries(new FormData(trafficConfigForm));
    config.url = config.url.trim();
    await api('/traffic/config', {method: 'PUT', body: JSON.stringify(config)});
    if (session !== trafficSession) return;
    trafficConfigForm.elements.password.value = '';
    $('traffic-config-note').textContent = config.url ? 'Настройки сохранены. Агент доставки проверит подключение.' : 'Доставка в ClickHouse отключена.';
    trafficConfigLoaded = false;
    stopTrafficSearch();
    $('traffic-results').hidden = true;
    $('traffic-results-note').textContent = 'Задайте фильтры и нажмите «Найти».';
    await refreshTraffic();
  } catch (err) {
    if (session === trafficSession) $('traffic-config-note').textContent = err.message;
  } finally {
    button.disabled = false;
  }
});

let connectionsGeneration = 0, connectionsBusy = false;
function resetConnections() {
 connectionsGeneration++;
 $('connections-all').checked = false;
 $('connections-rows').replaceChildren();
 $('connections-delete').disabled = true;
 $('connections-note').textContent = 'Задайте фильтр и обновите список.';
}
async function loadConnections(event) {
 event?.preventDefault();
 if (connectionsBusy || !isAdmin()) return;
 connectionsBusy = true;
 const generation = ++connectionsGeneration;
 $('connections-all').checked = false;
 const form = $('connections-search');
 const filter = Object.fromEntries(new FormData(form));
 filter.protocol = Number(filter.protocol);
 filter.port = Number(filter.port || 0);
 form.querySelector('button').disabled = true;
 $('connections-delete').disabled = true;
 $('connections-note').textContent = 'Чтение таблицы conntrack…';
 $('connections-rows').replaceChildren();
 try {
  const result = await api('/connections/list', {method:'POST',body:JSON.stringify(filter)});
  if (generation !== connectionsGeneration) return;
  for (const flow of result.flows) {
   const e = flow.event;
   const row = node('tr','','border-t border-slate-100');
   const cell = node('td','','p-2');
   const checkbox = document.createElement('input');
   checkbox.type = 'checkbox'; checkbox.value = flow.id;
   checkbox.disabled = flow.protected;
   checkbox.setAttribute('aria-label', 'Выбрать '+trafficEndpoint(e.src,e.sport)+' → '+trafficEndpoint(e.dst,e.dport));
   checkbox.style.width = 'auto';
   checkbox.addEventListener('change',()=>{
    $('connections-delete').disabled = connectionsBusy || !$('connections-rows').querySelector('input:checked');
   });
   cell.append(checkbox);
   if (flow.protected) {
    const lock = node('span','','connection-lock');
    lock.title = 'Защита панели · сброс недоступен';
    lock.setAttribute('role','img');
    lock.setAttribute('aria-label',lock.title);
    lock.append(uiIcon('shield'));
    cell.append(lock);
   }
   row.append(cell,
    node('td',trafficEndpoint(e.src,e.sport)+' → '+trafficEndpoint(e.dst,e.dport),'p-2 font-mono text-xs'),
    node('td',trafficEndpoint(e.reply_src,e.reply_sport)+' → '+trafficEndpoint(e.reply_dst,e.reply_dport),'p-2 font-mono text-xs'),
    node('td',(trafficProtocols[e.proto]||e.proto)+' / '+e.zone+' · '+flow.state,'p-2'),
    node('td',String(flow.timeout),'p-2'),
    node('td','','p-2'));
   row.lastElementChild.append(dataUnits.bytes(e.bytes,e.reply_bytes));
   $('connections-rows').append(row);
  }
  $('connections-note').textContent = 'Найдено '+result.total+'. '+(result.truncated?'Показана первая 1000, уточните фильтр. ':'')+'Состояния с портом управления защищены от сброса.';
 } catch(error) {
  if(generation===connectionsGeneration) $('connections-note').textContent=error.message;
 } finally {
  connectionsBusy=false;
  form.querySelector('button').disabled=false;
 }
}
$('connections-search').addEventListener('submit',loadConnections);
$('connections-delete').addEventListener('click',async()=>{
 const ids=Array.from($('connections-rows').querySelectorAll('input:checked')).map(el=>el.value);
 if(connectionsBusy || !ids.length || !confirm('Сбросить выбранные состояния conntrack ('+ids.length+')? Отображения NAT будут удалены. Разрешённый трафик может восстановить соединения.')) return;
 const generation=connectionsGeneration;
 connectionsBusy=true; $('connections-delete').disabled=true;
 try {
  const result=await api('/connections/delete',{method:'POST',body:JSON.stringify({ids})});
  if(generation!==connectionsGeneration)return;
  message('Состояния conntrack: удалено '+result.deleted+', уже отсутствует '+result.missing+', защищено '+result.protected+', ошибок '+result.failed+'.');
 }catch(error){if(generation===connectionsGeneration)message(error.message, true);}
 finally {connectionsBusy=false;if(generation===connectionsGeneration)await loadConnections();}
});

$('connections-all').addEventListener('change',event=>{
 if(connectionsBusy)return;
 for(const checkbox of $('connections-rows').querySelectorAll('input:not(:disabled)'))checkbox.checked=event.target.checked;
 $('connections-delete').disabled=!$('connections-rows').querySelector('input:checked');
});

$('audit-outage').onchange=()=>void refreshTraffic();
const auditSelect=$('audit-segment');
let auditBefore=0;
async function auditSegments(before){
  const session=trafficSession;
  if(checkingAudit)return;
  checkingAudit=true;
  const path=$('audit-path');
  path.textContent='';
  const out=$('traffic-check-result');
  for(const id of ['audit-latest','audit-older','audit-verify']) $(id).disabled=true;
  try {
    const {segments}=await api('/traffic/audit-check?before='+before);
    if(session!==trafficSession)return;
    if(!segments.length){out.textContent='Более ранних диапазонов нет';return;}
    auditSelect.replaceChildren(...segments.map(({id,run,window:w})=>
      new Option(new Date(w.min_ms).toLocaleString('ru-RU')+' · '+run.slice(0,8)+' · № '+w.first+'–'+w.last,id)));
    auditBefore=segments.at(-1).id;
    $('audit-older').disabled=segments.length<32;
    out.textContent='';
  } catch(e) {if(session===trafficSession)out.textContent=e.message;}
  finally {checkingAudit=false;$('audit-latest').disabled=false;$('audit-verify').disabled=!auditSelect.value;}
}
$('audit-latest').onclick=()=>auditSegments(0);
$('audit-older').onclick=()=>auditSegments(auditBefore);
let auditTimer, checkingAudit=false;
$('audit-auto').onchange=function(){
  clearInterval(auditTimer);
  if(!this.checked)return;
  const tick=()=>{
    if(!document.hidden && $('traffic-check-audit').getClientRects().length && !checkingAudit)$('traffic-check-audit').click();
  };
  tick();
  auditTimer=setInterval(tick,60000);
};
$('traffic-check-audit').onclick=$('audit-verify').onclick=async function(){
  if(checkingAudit)return;
  checkingAudit=true;
  const path=$('audit-path');
  path.textContent='';
  const out=$('traffic-check-result');
  const session=trafficSession;
  this.disabled=true;
  out.textContent='Сверяем журнал агента и ClickHouse…';
  try {
    const {result:r,audit:a,queued,buffered,path:p,path_error}=await api('/traffic/audit-check?path=1'+(this.id==='audit-verify'?'&segment='+auditSelect.value:''));
    if(session!==trafficSession)return;
    const w=r.window;
    path.textContent=p?[
      'По отпечатку · из '+trafficNumber(p.packets)+' пакетов',
      'совпало с правилом '+trafficNumber(p.rules),
      'из них по метке времени ядра '+trafficNumber(p.kernel_pairs||0),
      'дефицит / избыток записей правил в полных группах '+trafficNumber(p.rule_deficit||0)+' / '+trafficNumber(p.rule_surplus||0),
      'с событием NAT '+trafficNumber(p.nat||0),
      'без записи правила '+trafficNumber(p.missing_rule),
      'неоднозначно '+trafficNumber(p.ambiguous),
      'из них с разными метками времени '+trafficNumber(p.stamp_mismatch||0),
      'при этом совпал ID соединения '+trafficNumber(p.flow_candidates||0),
      'конфликты ID соединений '+trafficNumber(p.flow_conflicts||0),
      'без отпечатка '+trafficNumber(p.no_trace),
      'другое направление '+trafficNumber(p.wrong_direction),
      'разные адреса или порты '+trafficNumber(p.tuple_mismatch||0),
      'L7 '+trafficNumber(p.l7)+' / VPP '+trafficNumber(p.vpp),
      'неоднозначная связь с L7 или VPP '+trafficNumber(p.shared_trace||0),
      'Этапы зависят от правила. Отпечатки могут повторяться.'
    ].join(' · '):(path_error||'');
    const label=r.matched?'Диапазон совпадает':queued||buffered?'Есть расхождение, очередь ещё обрабатывается':'Есть расхождение';
    out.textContent=[label,'№ '+w.first+'–'+w.last,
      'Прямые '+trafficNumber(r.original)+' из '+trafficNumber(w.original),
      'Ответные '+trafficNumber(r.reply)+' из '+trafficNumber(w.reply),
      r.directions_checked ? (r.directions_match?'Направление каждого ID совпадает':'Расхождение направлений по ID'):'Старый диапазон, доступны только суммы по направлениям',
      'Уникальные ID '+trafficNumber(r.ids)+' из '+trafficNumber(r.rows)+' строк',
      'Отсутствует '+trafficNumber(r.missing)+', повторов '+trafficNumber(r.duplicates),
      'С запуска агента · отклонено '+trafficNumber(a.rejected)+', потери NFQUEUE '+trafficNumber(a.kernel_drops)+', ошибки '+trafficNumber(a.errors)].join(' · ');
    const history=$('audit-history');
    const line=node('li',new Date().toLocaleString('ru-RU')+' · '+label+' · № '+w.first+'–'+w.last+
      ' · прямых / ответных '+trafficNumber(r.original)+' / '+trafficNumber(r.reply)+
      ' · пропуски '+trafficNumber(r.missing)+' · повторы '+trafficNumber(r.duplicates)+
      (r.directions_checked ? (r.directions_match?' · направления совпали':' · ошибка направлений'):' · только суммы'),
      r.matched?'mt-2':'mt-2 text-red-700');
    history.prepend(line);
    if(history.childElementCount>10)history.lastElementChild.remove();
    $('audit-history-panel').hidden=false;
  } catch(e) {if(session===trafficSession)out.textContent=e.message;}
  finally {checkingAudit=false;this.disabled=this.id==='audit-verify'&&!auditSelect.value;}
};

function renderTransitAudit(state){
  const summary=$('audit-summary'), receipt=$('audit-receipt'), workers=$('audit-workers');
  summary.replaceChildren();
  receipt.textContent=workers.textContent='';
  const a=state.agent?.audit;
  if (!a || state.agent_error) {
    if(state.agent_error)receipt.textContent='Нет данных агента для сверки';
    return;
  }
  const r=state.receipt;
  const metric=(label,value,note)=>{
    const card=node('div');
    card.append(node('small',label),node('strong',value),node('small',note));
    summary.append(card);
  };
  const pair=v=>trafficNumber(v.original||0)+' / '+trafficNumber(v.reply||0);
  metric('На диске с запуска агента',pair(a),'Прямые / ответные');
  metric('NFQUEUE с запуска',trafficNumber(a.kernel_drops||0)+' / '+trafficNumber(a.rejected||0),'Потери ядра / отказы записи');
  if (r) {
    metric('Сверено в ClickHouse',pair(r),'Прямые / ответные в последней партии с пакетами');
    if(r.rows)metric('Связанные типы записей', [r.rules,r.l7,r.vpp].map(trafficNumber).join(' / '),'Правила / L7 / VPP в этой партии');
    receipt.textContent='Сверка партии · '+new Date(r.at_ms).toLocaleString('ru-RU')+
      (r.rows?' · '+trafficNumber(r.rows)+' строк · '+trafficNumber(r.duration_ms)+' мс':'')+
      (r.parts!=null?' · частей INSERT '+trafficNumber(r.parts):'')+
      (r.duration_ms>0&&r.rows?' · '+trafficNumber(Math.round(r.rows*1000/r.duration_ms))+' строк/с со сверкой':'')+
      (r.replay?' · восстановление, дослано '+trafficNumber(r.resent):'');
  } else receipt.textContent='Пока нет подтверждённой партии с пакетами';
  if(a.workers)workers.textContent='Записи по потокам VPP · '+Object.entries(a.workers).map(([id,count])=>{
    const d=a.worker_details?.[id];
    return '№ '+id+' — '+trafficNumber(count)+(d?' (LAN '+trafficNumber(d.lan)+', WAN '+trafficNumber(d.wan)+', из них отклонено '+trafficNumber(d.denied)+')':'');
  }).join(' · ');
  if(a.vpp_errors)metric('Ошибки VPP',trafficNumber(a.vpp_errors),'С запуска агента');
}

function lastDelivery(r){
  return 'Последняя сверенная партия · '+new Date(r.at_ms).toLocaleString('ru-RU')+' · прямых '+trafficNumber(r.original)+' · ответных '+trafficNumber(r.reply);
}
