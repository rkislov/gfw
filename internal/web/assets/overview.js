'use strict';

const [syncOverview, resetOverview] = (() => {
  const widgets = [...$('overview-widgets').children];
  const keys = widgets.map(widget => widget.dataset.widget);
  const select = $('overview-interface');
  const format = new Intl.NumberFormat('ru-RU', {maximumFractionDigits: 1});
  let windowMS = 120_000;
  const periodLabel = () => 'Период ' + windowMS / 60000 + ' мин · шаг 2 с';
  const sampleMS = 2_000;
  const colors = ['#0f766e', '#1d4ed8'];
  let preferences, account, polling, metricsTimer, runtimeTimer, runtimeBusy = false;
  let samples = [], points = [];

  const reports = {health:['system'],bandwidth:['interface','xdp']};
  let report;
  const enabled = key => report ? report.includes(key) : !preferences.hidden.includes(key);
  const visibleSession = () => isAdmin() && !$('app').hidden && !document.hidden;
  const active = () => visibleSession() && !$('page-overview').hidden;

  function loadLayout() {
    const stored = {};
    try { Object.assign(stored, JSON.parse(localStorage.getItem(account))); } catch {}
    const order = Array.isArray(stored.order) ? stored.order.filter(key => keys.includes(key)) : [];
    const hidden = Array.isArray(stored.hidden) ? stored.hidden.filter(key => keys.includes(key)) : [];
    const minutes=[2,5,15].includes(stored.minutes) ? stored.minutes : 2;
    windowMS=minutes*60000;
    $('overview-period').value=String(minutes);
    preferences = {minutes,order: [...new Set([...order, ...keys])], hidden, xdp: stored.xdp || '', interface: stored.interface || ''};
    layout();
  }

  $('overview-period').onchange = e => {
    preferences.minutes=Number(e.target.value);
    windowMS=preferences.minutes*60000;
    saveLayout();
    updateMetrics();
  };
  for (const [mode,order] of Object.entries({
    network:['interface','wan','routing','vpn','xdp','system'],
    security:['security','delivery','l7','ioc','feed','xdp','audit'],default:keys
  })) {
    $('layout-'+mode).onclick = () => {
      preferences.hidden=keys.filter(k=>!order.includes(k));
      preferences.order=[...order,...preferences.hidden];
      saveLayout();
      layout();
      stop();
      sync();
    };
  }

  function saveLayout() {
    try { localStorage.setItem(account, JSON.stringify(preferences)); } catch {}
  }

  function layout(focus) {
    const controls = preferences.order.map((key, index) => {
      const widget = widgets.find(item => item.dataset.widget === key);
      const title = widget.dataset.title;
      widget.hidden = !enabled(key);
      $('overview-widgets').append(widget);

      const control = node('div', '', 'flex items-center gap-2 rounded-lg bg-slate-50 px-3 py-2');
      const label = node('label', '', 'flex flex-1 items-center gap-2');
      const check = node('input', '', 'mt-0! size-4 w-4');
      check.type = 'checkbox';
      check.checked = enabled(key);
      check.addEventListener('change', () => {
        preferences.hidden = check.checked
          ? preferences.hidden.filter(item => item !== key)
          : [...preferences.hidden, key];
        widget.hidden = !check.checked;
        saveLayout();
        stop();
        sync();
      });
      label.append(check, document.createTextNode(title));
      control.append(label);
      for (const [step, arrow, action] of [[-1, '↑', 'Выше'], [1, '↓', 'Ниже']]) {
        const button = node('button', arrow, 'rounded border border-slate-300 px-2 py-0.5 text-sm');
        button.type = 'button';
        button.disabled = index + step < 0 || index + step >= preferences.order.length;
        button.setAttribute('aria-label', title + ' · ' + action);
        button.dataset.move = key + ':' + step;
        button.addEventListener('click', () => {
          const order = preferences.order;
          [order[index], order[index + step]] = [order[index + step], order[index]];
          saveLayout();
          layout(key + ':' + step);
        });
        control.append(button);
      }
      return control;
    });
    $('overview-layout').replaceChildren(...controls);
    if (focus) {
      const button = $('overview-layout').querySelector('[data-move="' + focus + '"]');
      (button.disabled ? button.parentElement.querySelector('input') : button).focus();
    }
  }

  const rateLabel = dataUnits.rate;

  function percent(value) {
    return value == null ? '—' : format.format(value) + '%';
  }

  function draw(canvas, fields, max, label, palette = colors) {
    const {width, height} = canvas.getBoundingClientRect();
    if (!width || !height) return;
    const ratio = window.devicePixelRatio || 1;
    canvas.width = Math.round(width * ratio);
    canvas.height = Math.round(height * ratio);
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    ctx.scale(ratio, ratio);
    const x0 = 76, x1 = width - 4, y0 = 10, y1 = height - 20;
    if (x1 <= x0) return;
    ctx.font = '11px system-ui';
    ctx.fillStyle = '#64748b';
    ctx.strokeStyle = '#e2e8f0';
    ctx.textBaseline = 'middle';
    for (const fraction of [0, 0.5, 1]) {
      const y = y1 - fraction * (y1 - y0);
      ctx.beginPath();
      ctx.moveTo(x0, y);
      ctx.lineTo(x1, y);
      ctx.stroke();
      ctx.fillText(label(max * fraction), 0, y, x0 - 8);
    }
    ctx.fillText('−'+windowMS/60000+' мин', x0, height - 7);
    ctx.textAlign = 'right';
    ctx.fillText('сейчас', x1, height - 7);

    const last = points.at(-1)?.time ?? 0;
    for (const [index, field] of fields.entries()) {
      ctx.strokeStyle = palette[index];
      ctx.fillStyle = palette[index];
      ctx.lineWidth = 2;
      let previousX, previousY, previousTime;
      for (const point of points) {
        if (point[field] == null) {
          if (!(point.busy && xdpSeries.includes(field))) previousTime = undefined;
          continue;
        }
        const x = x1 - (last - point.time) * (x1 - x0) / windowMS;
        const y = y1 - Math.min(point[field] / max, 1) * (y1 - y0);
        ctx.beginPath();
        const averaged = point.averaged && xdpSeries.includes(field);
        if (previousTime !== undefined && (point.time - previousTime < 2 * sampleMS || averaged)) {
          ctx.setLineDash(averaged ? [5,3] : []);
          ctx.moveTo(previousX, previousY);
          ctx.lineTo(x, y);
          ctx.stroke();
          ctx.setLineDash([]);
        } else {
          ctx.arc(x, y, 2, 0, 2 * Math.PI);
          ctx.fill();
        }
        previousX = x;
        previousY = y;
        previousTime = point.time;
      }
    }
  }

  function drawCharts() {
    draw($('overview-system-chart'), ['cpu', 'memory'], 100, percent);
    let peak = 1000;
    for (const point of points) peak = Math.max(peak, point.rx ?? 0, point.tx ?? 0);
    const unit = 10 ** Math.floor(Math.log10(peak));
    draw($('overview-link-chart'), ['rx', 'tx'], Math.ceil(peak / unit) * unit, rateLabel);
    let pps = 2;
    for (const point of points) for (const key of xdpSeries) pps = Math.max(pps, point[key] || 0);
    const step = 10 ** Math.floor(Math.log10(pps));
    draw($('overview-xdp-chart'), xdpSeries, Math.ceil(pps / step) * step, packets, xdpColors);
  }

  function difference(now, before) {
    const delta = BigInt(now) - BigInt(before);
    return delta >= 0n ? Number(delta) : null;
  }

  const xdpSelect = $('overview-xdp-interface');
  const xdpSeries = ['passed', 'feed_drops', 'manual_drops'];
  const xdpColors = ['#0f766e', '#d97706', '#be3455'];
  [...$('overview-xdp-legend').children].forEach((item,i) => item.style.setProperty('--series', xdpColors[i]));
  const packets = n => n == null ? '—' : format.format(n) + ' пак/с';

  function xdpRate(point, sample, previous, name) {
    const ports = x => (x?.ports || []).filter(p => !name || p.name === name);
    const current = ports(sample.xdp), before = ports(previous.xdp);
    if (!current.length || current.length !== before.length || sample.xdp.error || previous.xdp.error) return;
    if (!name && [previous,sample].some(s => s.xdp.interfaces?.some(n => !s.xdp.ports.some(p => p.name === n)))) return;
    const rates = [0,0,0];
    for (const port of current) {
      const old = before.find(p => p.name === port.name && p.ifindex === port.ifindex && p.program === port.program);
      if (!old) return;
      for (const [i,key] of xdpSeries.entries()) {
        const delta = difference(port[key],old[key]);
        if (delta == null) return;
        rates[i] += delta * 1000 / (sample.uptime_ms - previous.uptime_ms);
      }
    }
    xdpSeries.forEach((key,i) => point[key] = rates[i]);
  }

  function renderXDP(xdp, error) {
    const status = $('overview-xdp-status');
    const ports = xdp?.ports || [];
    const names = ports.map(p => p.name);
    const expected = xdp?.interfaces || [];
    const missing = expected.filter(n => !names.includes(n));
    const problem = error || xdp?.error || (missing.length ? 'Нет данных с ' + missing.join(', ') : '');
    const state = problem ? 'error' : xdp?.pending ? 'pending' : ports.length ? 'active' : 'off';
    status.dataset.state = state;
    status.textContent = {error:'Нет данных', pending:'Ждёт подтверждения', active:'Работает', off:xdp ? 'Выключено' : 'Недоступно'}[state];
    const mode = xdp?.mode === 'native' ? 'В драйвере' : 'Generic';
    $('overview-xdp-detail').textContent = [ports.length ? mode + ' · ' + names.join(', ') : '', problem ||
      (!xdp ? 'Для XDP нужен Linux-агент с включённым модулем.' : !ports.length ?
        (xdp.pending ? 'Отключение профиля до подтверждения.' : 'Ранняя фильтрация на WAN отключена.') : '')].filter(Boolean).join(' · ');
    $('overview-xdp-data').hidden = !ports.length;
    xdpSelect.hidden = !ports.length || Math.max(expected.length, ports.length) < 2;
    const options = [...new Set([...expected,...names])].sort();
    if (options.join(',') !== xdpSelect.dataset.names) {
      xdpSelect.replaceChildren(new Option('Все WAN',''),...options.map(n => new Option(n,n)));
      xdpSelect.dataset.names = options.join(',');
    }
    xdpSelect.value = options.length > 1 && options.includes(preferences.xdp) ? preferences.xdp : '';
    return xdpSelect.value;
  }

  function updateMetrics() {
    const sample = samples.at(-1);
    if (!sample) return;
    const lastXDP = samples.findLast(s => !s.xdp?.busy);
    const waiting = sample.xdp?.busy && lastXDP?.xdp?.ports?.length && !lastXDP.xdp.error &&
      sample.uptime_ms - lastXDP.uptime_ms <= 2.5 * sampleMS;
    const xdpName = renderXDP(waiting ? lastXDP.xdp : sample.xdp);
    if (waiting) {
      $('overview-xdp-status').dataset.state = 'pending';
      $('overview-xdp-status').textContent = 'Ждём замер';
    }
    const names = sample.interfaces.map(link => link.name);
    if (!names.every((name, i) => name === select.options[i]?.value) || names.length !== select.options.length) {
      select.replaceChildren(...names.map(name => new Option(name, name)));
    }
    const name = names.includes(preferences.interface) ? preferences.interface : names.find(item => item !== 'lo') ?? names[0];
    if (select.value !== name) select.value = name ?? '';
    select.disabled = !name;
    const now = sample.uptime_ms;
    points = samples.map((s,i) => {
      const previous = samples[i-1];
      const p = {time:s.uptime_ms, memory:(1 - s.memory_available / s.memory_total) * 100};
      const dt = s.uptime_ms - previous?.uptime_ms;
      p.busy = s.xdp?.busy;
      if (dt > 0 && dt < 2 * sampleMS && !p.busy) {
        let start = i - 1;
        while (start > 0 && samples[start].xdp?.busy && i - start < 3) start--;
        const base = samples[start];
        if (s.uptime_ms - base.uptime_ms <= 3.5 * sampleMS) {
          xdpRate(p,s,base,xdpName);
          p.averaged = start !== i - 1 && p.passed != null;
        }
      }
      if (!(dt > 0 && dt < 2 * sampleMS)) return p;
      const total = difference(s.cpu.total, previous.cpu.total);
      const idle = difference(s.cpu.idle, previous.cpu.idle);
      if (total > 0 && idle != null && idle <= total) p.cpu = (1 - idle / total) * 100;
      const link = s.interfaces.find(item => item.name === name);
      const before = previous.interfaces.find(item => item.name === name);
      if (link && before) {
        const rx = difference(link.rx_bytes, before.rx_bytes);
        const tx = difference(link.tx_bytes, before.tx_bytes);
        if (rx != null) p.rx = rx * 8000 / dt;
        if (tx != null) p.tx = tx * 8000 / dt;
      }
      return p;
    }).filter(p => now - p.time <= windowMS);
    const point = points.at(-1);
    $('overview-xdp-passed').textContent = packets(point.passed);
    $('overview-xdp-feed').textContent = packets(point.feed_drops);
    $('overview-xdp-manual').textContent = packets(point.manual_drops);
    $('overview-xdp-note').textContent = waiting ? 'Агент занят. Ждём новые показания счётчиков.' :
      point.passed == null ? 'Собираем замеры…' : periodLabel() +
      (points.some(p => p.averaged) ? ' · Пунктир показывает среднюю скорость за интервал между замерами.' : '');
    $('overview-cpu').textContent = percent(point.cpu);
    $('overview-memory').replaceChildren(percent(point.memory) + ' · ', dataUnits.bytes(sample.memory_total - sample.memory_available));
    $('overview-rx').textContent = rateLabel(point.rx);
    $('overview-tx').textContent = rateLabel(point.tx);
    $('overview-uptime').textContent = 'Время работы ' + Math.floor(now / 3600000) + ' ч ' + Math.floor(now / 60000) % 60 + ' мин';
    $('overview-system-note').textContent = point.cpu == null ? 'Собираем замеры…' : periodLabel();
    $('overview-link-note').textContent = !name ? 'Интерфейсы недоступны' :
      point.rx == null || point.tx == null ? 'Собираем замеры…' : periodLabel();
    drawCharts();
  }

  function clearMetrics(note) {
    samples = [];
    renderXDP(null,note);
    points = [];
    for (const id of ['overview-cpu', 'overview-memory', 'overview-rx', 'overview-tx']) $(id).textContent = '—';
    $('overview-uptime').textContent = '';
    select.disabled = true;
    $('overview-system-note').textContent = note;
    $('overview-link-note').textContent = note;
    drawCharts();
  }

  function renderRows(target, rows) {
    $(target).replaceChildren(...rows.map(([title, detail, page]) => {
      const row = node('li', '', 'flex flex-wrap items-baseline justify-between gap-2 py-2');
      const label = node(page ? 'a' : 'span', title, 'break-all font-medium');
      if (page) { label.href = '#' + page; label.classList.add('text-teal-800', 'hover:underline'); }
      row.append(label, node('span', detail, 'break-all text-xs text-slate-500'));
      return row;
    }));
  }

  // Align all four timelines, but scale each separately so a packet burst
  // cannot hide a single file detection. Missing samples stay distinct from zero.
  function renderSecurity(series){
    const root=$('overview-security'),note=$('security-period');
    const activeRow=root.contains(document.activeElement)?document.activeElement.dataset.row:null;
    root.replaceChildren();
    if(!series?.length){note.textContent='История событий недоступна.';return;}
    const specs=[
      ['checked','HTTPS · проверено','tlsproxy','#0f766e'],
      ['blocked','HTTPS · блокировки','security','#be3656'],
      ['ioc','Файловые IOC в HTTPS','security','#b45309'],
      ['dropped','XDP · отброшено пакетов','xdp','#2563ae']
    ];
    const time=i=>new Date(series[i].at).toLocaleTimeString('ru-RU');
    const svg=tag=>document.createElementNS('http://www.w3.org/2000/svg',tag);
    const totalLabel=time(0)+' – сейчас · шаг 20 с · у каждой строки своя шкала';
    note.textContent=totalLabel;
    for(const [key,title,page,color] of specs){
      const values=series.map(b=>b.available&&(key!=='dropped'||b.sampled)?b[key]:null);
      const peak=Math.max(1,...values);
      const total=values.some(n=>n!==null)?values.reduce((sum,n)=>sum+(n??0),0):null;
      const label=node('a',title,'text-teal-800 hover:underline');label.href='#'+page;
      const value=node('strong');
      const chart=svg('svg');
      chart.setAttribute('viewBox','0 0 '+values.length*10+' 36');
      chart.setAttribute('preserveAspectRatio','none');
      chart.setAttribute('tabindex','0');
      chart.setAttribute('role','slider');
      chart.setAttribute('aria-label',title+' по времени');
      chart.setAttribute('aria-valuemin','0');
      chart.setAttribute('aria-valuemax',String(values.length-1));
      chart.dataset.row=key;
      for(const v of values){
        const bar=svg('rect'),height=v===null?36:v===0?1:Math.max(3,34*v/peak);
        bar.setAttribute('x',chart.childElementCount*10+1);
        bar.setAttribute('y',36-height);
        bar.setAttribute('width',8);
        bar.setAttribute('height',height);
        bar.setAttribute('rx',1);
        bar.setAttribute('fill',v===null?'#f1f5f9':v===0?'#cbd5e1':color);
        chart.append(bar);
      }
      let pos=values.length-1;
      function display(i){
        const current=i!=null;
        pos=current?Math.max(0,Math.min(i,values.length-1)):values.length-1;
        const n=current?values[pos]:total;
        value.textContent=n===null?'—':format.format(n);
        chart.setAttribute('aria-valuenow',String(pos));
        chart.setAttribute('aria-valuetext',time(pos)+' · '+(values[pos]??'нет данных'));
        for(const [k,b] of Array.from(chart.children).entries())b.classList.toggle('selected',current&&k===pos);
        note.textContent=current?title+' · '+time(pos)+' – '+(pos+1<series.length?time(pos+1):'сейчас')+' · '+(n??'нет данных'):totalLabel;
      }
      display(null);
      chart.onpointermove=chart.onpointerdown=e=>{
        const box=chart.getBoundingClientRect();
        display(Math.floor((e.clientX-box.left)*values.length/box.width));
      };
      chart.onfocus=()=>display(pos);
      chart.onkeydown=e=>{
        const next={ArrowLeft:pos-1,ArrowRight:pos+1,Home:0,End:values.length-1}[e.key];
        if(typeof next==='number'){e.preventDefault();display(next);}
      };
      chart.onblur=chart.onpointerleave=()=>display(null);
      root.append(label,chart,value);
      if(activeRow===key)chart.focus({preventScroll:true});
    }
  }

  function renderServices(data) {
    const rows = [];
    const add = (title, detail, page, condition) => { if (condition) rows.push([title, detail, page]); };
    add('Межсетевой экран', 'nftables', 'firewall', data.firewall?.enabled && (data.firewall.confirmed_revision || data.firewall.pending?.status === 'pending'));
    add('Go DNS', 'Слушатель активен', 'dns', data.services?.runtime?.dns_running);
    add('Go DHCP', 'Активных слушателей: ' + data.services?.runtime?.dhcp_running, 'dhcp', data.services?.runtime?.dhcp_running);
    add('FESS', 'Reverse proxy / WAF', 'fess', data.fess?.enabled);
    add('Suricata', data.ids?.runtime?.mode?.toUpperCase() || 'IDS', 'ids', data.ids?.runtime?.running);
    add('WireGuard', 'Интерфейсы подняты', 'wireguard', data.wireguard?.runtime?.some(tunnel => tunnel.up));
    add('OpenVPN', 'Есть запущенные экземпляры', 'openvpn', data.openvpn?.agent?.runtime?.some(instance => instance.running));
    add('IPsec', 'Конфигурация загружена', 'ipsec', data.ipsec?.agent?.runtime?.some(tunnel => tunnel.loaded));
    add('Ранняя фильтрация', 'XDP', 'xdp', data.xdp?.runtime?.length);
    add('Ускорение транзита', 'Flowtable', 'firewall', data.flow?.active);
    add('Захват пакетов', 'Идёт захват', 'capture', data.capture?.sessions?.some(session => session.state === 'running'));
    add('Коллектор трафика', 'conntrack / NFLOG', 'traffic', data.traffic?.agent?.conntrack || data.traffic?.agent?.nflog);
    add('Экспорт трафика', 'ClickHouse', 'logsettings', data.traffic?.ready && !data.traffic.error);
    renderRows('overview-running', rows);
    const partial = Object.keys(data).some(key => key !== 'feed' && data[key] === null) ||
      data.openvpn?.agent?.runtime_error || data.ipsec?.agent?.runtime_error || data.wireguard?.runtime_error ||
      data.traffic?.agent_error || data.services?.runtime?.error || data.ids?.runtime?.error || data.xdp?.error || data.fess?.error;
    $('overview-running-note').textContent = trafficWarning(data.traffic) || (partial ? 'Часть служб не предоставила состояние.' :
      rows.length ? '' : 'Активных служб нет.');
  }

  function renderVPN(data) {
    const rows = [];
    const openvpn = data.openvpn?.agent;
    const ipsec = data.ipsec?.agent;
    for (const instance of openvpn?.runtime ?? []) {
      if (!instance.running || instance.mode !== 'server') continue;
      for (const session of instance.sessions ?? []) {
        rows.push([session.username || session.name || 'Клиент', 'OpenVPN · ' + (session.address || instance.interface), 'openvpn']);
      }
    }
    for (const tunnel of ipsec?.runtime ?? []) {
      const config = ipsec.active?.tunnels?.find(item => item.id === tunnel.id);
      for (const session of tunnel.sessions ?? []) {
        rows.push([session.username || session.identity || config?.name || 'Шлюз', 'IKEv2 · ' + (config?.name || 'активная SA'), 'ipsec']);
      }
    }
    const now = Date.now();
    for (const tunnel of data.wireguard?.runtime ?? []) {
      if (!tunnel.up) continue;
      for (const peer of tunnel.peers ?? []) {
        const age = now - Date.parse(peer.last_handshake);
        if (age >= -5000 && age <= 180_000) {
          rows.push([peer.name || peer.id, 'WireGuard · handshake ' + Math.max(0, Math.floor(age / 1000)) + ' с назад', 'wireguard']);
        }
      }
    }
    renderRows('overview-vpn', rows);
    const partial = [data.wireguard, data.openvpn, data.ipsec].some(result => result === null) ||
      openvpn?.runtime_error || ipsec?.runtime_error || data.wireguard?.runtime_error ||
      openvpn?.runtime?.some(instance => instance.sessions_error);
    const note = partial ? 'Часть VPN не предоставила состояние. ' : rows.length ? '' : 'Активных сеансов нет. ';
    $('overview-vpn-note').textContent = note + 'Для WireGuard показаны пиры с handshake за 3 минуты.';
  }

  function renderIOC(feed, ids, xdp, services) {
    showFileActivity('overview-file-activity',ids);
    const dns = services?.runtime;
    const drops = xdp?.runtime?.reduce((n,p) => n + p.feed_drops,0);
    const xdpFeed = xdp?.confirmed?.feed;
    const latest = feed?.entries?.find(e => e.name === 'ips.txt')?.sha256;
    const stale = latest && xdpFeed && latest !== xdpFeed.sha256;
    const rows = [
      ['IP · XDP',!xdp || xdp.error ? 'Нет данных' : !xdp.runtime?.length ? 'XDP выключен' :
        xdp.target ? 'Ожидает подтверждения' : !xdpFeed ? 'Фид выключен' :
        format.format(drops) + ' пакетов заблокировано' + (stale ? ' · есть новый снимок' : ''),'xdp'],
      ['Домены · DNS',!dns ? 'Нет данных' : !dns.dns_running ? 'DNS выключен' : !dns.dns_filter ? 'Фид выключен' :
        format.format(dns.blocked) + ' блокировок из ' + format.format(dns.queries) + ' запросов','dnsblocks']
    ];
    renderRows('overview-ioc-work',rows);
  }

  function renderSnapshot(feed,ids){
    const status = $('overview-ioc-status');
    status.textContent = !feed ? 'Данные подписки недоступны' : !feed.success_at ? 'Снимок ещё не загружен' :
      feed.stale ? 'Снимок устарел' : 'Снимок актуален';
    status.classList.toggle('text-amber-800', Boolean(feed?.stale));
    const details = [];
    if (feed?.success_at) details.push(['Последнее обновление', new Date(feed.success_at).toLocaleString('ru-RU')]);
    if (feed) details.push(['Обновление', !feed.has_key ? 'ключ подписки не настроен' :
      feed.interval_hours ? 'каждые ' + feed.interval_hours + ' ч' : 'вручную']);
    for (const [name, label] of [['iocs.json', 'IOC'], ['ips.txt', 'IP/CIDR'], ['domains.txt', 'Домены']]) {
      const entry = feed?.entries?.find(item => item.name === name);
      if (entry) details.push([label, format.format(entry.count)]);
    }
    const activeSnapshot = ids?.runtime?.file_ioc_snapshot;
    const downloadedSnapshot = feed?.entries?.find(item => item.name === 'iocs.json')?.sha256;
    if (activeSnapshot && downloadedSnapshot) details.push(['IOC в Suricata',
      activeSnapshot === downloadedSnapshot ? 'Последний загруженный снимок' : 'Другой снимок']);
    $('overview-ioc-details').replaceChildren(...details.map(([key, value]) => {
      const row = node('div', '', 'flex justify-between gap-3');
      row.append(node('dt', key), node('dd', value, 'text-right'));
      return row;
    }));
    $('overview-ioc-error').textContent = feed?.error ?
      'Последняя попытка ' + new Date(feed.attempt_at).toLocaleString('ru-RU') + ' завершилась ошибкой.' : '';
  }

  async function collectMetrics(signal) {
    try {
      const cursor = samples.at(-1)?.uptime_ms;
      const path = '/metrics/history' + (cursor == null ? '' : '?after=' + cursor);
      const data = await api(path, {signal: AbortSignal.any([signal, AbortSignal.timeout(4000)])});
      if (signal.aborted || !active()) return;
      samples = (data.reset ? data.samples : samples.concat(data.samples)).slice(-452);
      updateMetrics();
    } catch (err) {
      if (!signal.aborted && visibleSession()) clearMetrics(err.message);
    }
    if (!signal.aborted && active()) metricsTimer = setTimeout(() => collectMetrics(signal), sampleMS);
  }

  function renderDeliveryWidget(state, flow){
    const status=$('delivery-state'), box=$('overview-packet-chart');
    const t=state?.agent, a=t?.audit;
    box.replaceChildren();
    renderRows('overview-delivery',[]);
    if(!a || state.agent_error){
      status.classList.toggle('text-red-700', Boolean(state?.agent_error));
      status.textContent=state?.agent_error || 'Нет данных коллектора';
      return;
    }
    const issues=[], notes=[];
    if (!a.ready) (flow?.packet_audit ? issues : notes).push(packetAuditStatus(a, flow));
    if (state.error) issues.push('Ошибка доставки в ClickHouse');
    else if (!state.config?.url) notes.push('Доставка в ClickHouse отключена');
    else if (!state.ready) notes.push('Подключение к ClickHouse…');
    else if (!state.receipt) notes.push('Ожидается первая сверка с ClickHouse');
    else notes.push('Последняя доставка в ClickHouse подтверждена');
    if(a.kernel_drops || a.rejected || a.errors || a.vpp_errors || t.lost || t.buffer_overflow || t.nflog_invalid || t.nflog_loss || t.conntrack_loss || t.error) issues.push('Есть отказы или ошибки сбора с запуска агента');
    if(t.evicted) issues.push('Вытеснено из очереди за всё время · '+trafficNumber(t.evicted));
    if(state.ack_pending) issues.push('Ожидается подтверждение очереди');
    status.classList.toggle('text-red-700',issues.length>0);
    status.textContent=issues.concat(notes).join(' · ');
    const rows=[
      ['На диске с запуска · прямые / ответные',trafficNumber(a.original)+' / '+trafficNumber(a.reply),'logsettings'],
      ['Очередь всех событий',trafficNumber(t.queued)+' из '+trafficNumber(t.capacity),'logsettings'],
      ['Отклонено / потери NFQUEUE',trafficNumber(a.rejected)+' / '+trafficNumber(a.kernel_drops),'logsettings'],
      ['Выход VPP / запрет модуля',trafficNumber(a.vpp_egress||0)+' / '+trafficNumber(a.vpp_denied||0),'logsettings']
    ];
    if(t.fill_seconds!=null) rows.push(['До заполнения',queueDuration(t.fill_seconds),'logsettings']);
    if(state.receipt) rows.push(['ClickHouse',lastDelivery(state.receipt),'logsettings']);
    renderRows('overview-delivery',rows);
    renderQueueCharts(t.history,box,true);
  }

  async function collectRuntime(signal) {
    runtimeTimer = null;
    if (runtimeBusy || !active()) return;
    runtimeBusy = true;
    const requests = {};
    if(enabled('l7')) requests.firewall='/changes/state';
    if(enabled('security')) requests.security='/security/events';
    if (enabled('vpn') || enabled('modules')) Object.assign(requests, {
      wireguard: '/wireguard/state', openvpn: '/openvpn/runtime/state', ipsec: '/ipsec/state'
    });
    if (enabled('modules')) Object.assign(requests, {
      firewall: '/changes/state', services: '/services/state', fess: '/fess/state', ids: '/ids/state',
      xdp: '/xdp/state', flow: '/firewall/flow', capture: '/captures', traffic: '/traffic/status'
    });
    if (enabled('delivery')) Object.assign(requests, {traffic:'/traffic/status', flow:'/firewall/flow'});
    if (enabled('feed')) Object.assign(requests,{feed:'/feed',ids:'/ids/state'});
    if (enabled('ioc')) Object.assign(requests, {feed: '/feed', ids: '/ids/state', xdp:'/xdp/state', services:'/services/state'});
    const bounded = AbortSignal.any([signal, AbortSignal.timeout(7000)]);
    const data = Object.fromEntries(await Promise.all(Object.entries(requests).map(async ([key, path]) => {
      return [key, await api(path, {signal: bounded}).catch(() => null)];
    })));
    runtimeBusy = false;
    if (signal.aborted || !active()) return;
    if(enabled('l7')){
      const s=data.firewall?.l7;
      renderRows('overview-l7',s?[
        ['nDPI',s.running?'Работает · '+s.workers+' потоков':'Остановлен','ndpi'],
        ['Решения / неизвестные',format.format(s.classified)+' / '+format.format(s.unknown),'analytics'],
        ['Пакеты / из кеша',format.format(s.packets)+' / '+format.format(s.hits),'traffic'],
        ['Отброшено / из них сверх лимита',format.format(s.denied)+' / '+format.format(s.limited),'traffic'],
        ['Ожидания очереди / таймауты nDPI',format.format(s.backpressure||0)+' / '+format.format(s.timeouts||0),'traffic'],
        ['Ошибки',format.format(s.errors),'firewall']
      ]:[['Анализ L7',data.firewall?'Выключен':'Нет данных','ndpi']]);
    }
    if(enabled('delivery')) renderDeliveryWidget(data.traffic, data.flow);
    if(enabled('security'))renderSecurity(data.security?.series);
    if(enabled('feed'))renderSnapshot(data.feed,data.ids);
    if (enabled('modules')) renderServices(data);
    if (enabled('vpn')) renderVPN(data);
    if (enabled('ioc')) renderIOC(data.feed, data.ids, data.xdp, data.services);
    runtimeTimer = setTimeout(() => collectRuntime(signal), 20_000);
  }

  function stop() {
    polling?.abort();
    polling = null;
    runtimeBusy = false;
    clearTimeout(metricsTimer);
    clearTimeout(runtimeTimer);
    runtimeTimer = null;
  }

  function sync() {
    if (!active()) { stop(); return; }
    const key = 'gfw.dashboard.' + currentAccount.user;
    const next = reports[$('page-overview').dataset.report];
    if (next !== report || account !== key) {
      stop();
      report = next;
      $('overview-layout').parentElement.hidden = !!report;
      account = key;
      loadLayout();
    }
    if (!polling) {
      polling = new AbortController();
      if (enabled('system') || enabled('interface') || enabled('xdp')) void collectMetrics(polling.signal);
    }
    if (active() && (enabled('delivery') || enabled('modules') || enabled('vpn') || enabled('ioc') || enabled('feed') || enabled('security') || enabled('l7')) && !runtimeBusy && !runtimeTimer) void collectRuntime(polling.signal);
  }

  select.addEventListener('change', () => {
    preferences.interface = select.value;
    saveLayout();
    updateMetrics();
  });
  xdpSelect.addEventListener('change', () => {
    preferences.xdp = xdpSelect.value;
    saveLayout();
    updateMetrics();
  });
  const observer = new ResizeObserver(drawCharts);
  observer.observe($('overview-xdp-chart'));
  observer.observe($('overview-system-chart'));
  observer.observe($('overview-link-chart'));
  document.addEventListener('visibilitychange', sync);
  sync();
  return [sync, () => {
    stop();
    account = null;
    clearMetrics('Собираем замеры…');
    renderDeliveryWidget(null);
    renderRows('overview-l7', []);
    $('overview-security').replaceChildren();
    $('security-period').textContent='Собираем события…';
    renderSnapshot(null);
    renderRows('overview-running', []);
    renderRows('overview-vpn', []);
    renderIOC(null);
  }];
})();
