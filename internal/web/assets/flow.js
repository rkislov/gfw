'use strict';

const flowForm = $('flow-form');
let flowLoading = false, flowSession = 0;
const flowNumber = new Intl.NumberFormat('ru-RU');

function renderFlowDraft() {
  const config = snapshot.config;
  const enabled = Boolean(config.flowtable);
  const selected = config.flowtable?.interfaces || [];
  flowForm.elements.enabled.checked = enabled;
  flowForm.elements.packet_audit.checked = Boolean(config.packet_audit);
  flowForm.elements.audit_tickets.checked = Boolean(config.audit_tickets);
  flowForm.elements.audit_local.checked = Boolean(config.audit_local);
  $('flow-ports').disabled = !enabled;
  const ports = [...new Set(config.zones.filter(zone => !['vpn', 'management'].includes(zone.kind)).flatMap(zone => zone.interfaces))].sort();
  $('flow-interfaces').replaceChildren(...ports.map(name => {
    const label = node('label', '', 'flex items-center gap-2 rounded-lg border px-3 py-2 text-sm');
    const box = document.createElement('input');
    box.type = 'checkbox';
    box.name = 'interface';
    box.value = name;
    box.checked = selected.includes(name);
    box.className = 'mt-0 size-4 w-4 p-0 accent-teal-700';
    label.append(box, node('span', name));
    return label;
  }));
  if (!ports.length) $('flow-interfaces').append(node('p', 'Добавьте интерфейсы в транзитные зоны.', 'text-sm text-slate-500'));
  const scheduled = config.rules.some(r => r.enabled && r.schedule);
  const rows = config.rules.filter(r => r.chain === 'forward').map(r => {
    const protocol = r.service ? config.service_groups?.find(g => g.id === r.service)?.protocol : r.protocol;
    const excluded = config.zones.some(z => [r.source_zone, r.destination_zone].includes(z.id) && ['vpn', 'management'].includes(z.kind));
    const reason = !config.stateful || !r.enabled || r.action !== 'accept' || !['tcp', 'udp', 'tcp_udp'].includes(protocol) ? 'нужен разрешённый транзит TCP/UDP со stateful' :
      scheduled || r.schedule ? 'расписание' : excluded ? 'защищённая зона' :
      r.log_mode || r.log_required ? 'режим журнала' :
      r.inspection || r.l7 || r.https || r.gateway || r.access_group || r.limits || config.quarantine ? 'дополнительная обработка' : '';
    const label = node('label', '', 'flex items-center gap-2 text-sm');
    const box = document.createElement('input');
    box.type = 'checkbox';
    box.name = 'accelerate';
    box.value = r.id;
    box.checked = Boolean(r.fast_path);
    box.disabled = Boolean(reason && !box.checked);
    box.className = 'm-0 size-4 w-4';
    label.append(box, node('span', r.name));
    if (reason) label.append(node('span', reason, 'text-xs text-slate-500'));
    return label;
  });
  $('flow-rules').replaceChildren(...(rows.length ? rows : [node('p', 'Нет правил транзита.')]));
  const rules = config.rules.filter(rule => rule.enabled && rule.fast_path).length;
  $('flow-draft').textContent = config.packet_audit ? 'В конфигурации выбран аудит транзита в обе стороны.' : enabled ? `Выбрано ${selected.length} интерфейсов и ${rules} правил с ускорением.` : 'Ускорение в настройках выключено.';
}

flowForm.elements.enabled.addEventListener('change', () => { $('flow-ports').disabled = !flowForm.elements.enabled.checked; });
flowForm.addEventListener('submit', event => {
  event.preventDefault();
  if (!snapshot) return;
  const enabled = flowForm.elements.enabled.checked;
  const interfaces = new FormData(flowForm).getAll('interface');
  if (enabled && (interfaces.length < 2 || interfaces.length > 16)) {
    $('flow-draft').textContent = 'Выберите от 2 до 16 интерфейсов.';
    return;
  }
  if (enabled && flowForm.elements.packet_audit.checked) {
    $('flow-draft').textContent = 'Для аудита пакетов отключите ускорение.';
    return;
  }
  if (flowForm.elements.packet_audit.checked) {
    const reduced = snapshot.config.rules.find(r => r.enabled && r.chain === 'forward' && r.log_mode);
    if (reduced) {
      $('flow-draft').textContent = 'Для правила «' + reduced.name + '» выберите журнал каждого пакета.';
      return;
    }
    for (const box of $('flow-rules').querySelectorAll('input:enabled')) box.checked = false;
  }
  snapshot.config.packet_audit = flowForm.elements.packet_audit.checked || undefined;
  snapshot.config.audit_local = (snapshot.config.packet_audit && flowForm.elements.audit_local.checked) || undefined;
  snapshot.config.audit_tickets = (snapshot.config.packet_audit && flowForm.elements.audit_tickets.checked) || undefined;
  snapshot.config.flowtable = enabled ? {interfaces} : undefined;
  for (const box of $('flow-rules').querySelectorAll('input:enabled')) {
    const rule = snapshot.config.rules.find(r => r.id === box.value);
    if (rule && Boolean(rule.fast_path) !== box.checked) rule.fast_path = box.checked;
  }
  markDirty();
  renderRules();
});

async function refreshFlow() {
  if (flowLoading || $('app').hidden) return;
  const session = flowSession;
  flowLoading = true;
  try {
    const state = await api('/firewall/flow');
    if (session !== flowSession) return;
    $('flow-status').textContent = state.packet_audit ?
      (state.audit_ready ? 'Аудит транзита включён · обработчик готов' : 'Обработчик аудита недоступен · транзит заблокирован') :
      state.active ? `Ускорение работает · ревизия ${state.revision} · ${state.interfaces.join(', ')}` :
      state.configured ? 'Ускорение приостановлено' : state.available ? 'Ускорение выключено' : 'Нужен Linux-агент';
    renderAuditCounters(state);
    $('flow-reason').textContent = state.reason || '';
    $('flow-excluded').replaceChildren(...state.excluded.map(port => node('li', `${port.interface} · ${port.reason}`)));
    $('flow-counters').hidden = !state.active || !state.counters;
    if (state.counters) {
      for (const [id, value] of Object.entries({tcp: state.counters.tcp, udp: state.counters.udp, packets: state.counters.ingress_packets, bytes: state.counters.ingress_bytes})) {
        $('flow-' + id).replaceChildren(id === 'bytes' ? dataUnits.bytes(value) : flowNumber.format(value));
      }
    }
  } catch (err) {
    if (session === flowSession) {
      $('flow-counters').hidden = true;
      renderAuditCounters({});
      $('flow-reason').textContent = err.message;
    }
  } finally {
    if (session === flowSession) flowLoading = false;
  }
}

function renderAuditCounters(state) {
  const box = $('flow-audit');
  box.hidden = !state.packet_audit;
  box.replaceChildren();
  if (box.hidden) return;
  const counts = state.audit_hooks || {}, audit = state.audit;
  const fmt = value => value == null ? '—' : flowNumber.format(value);
  function group(title, metrics) {
    const grid = node('dl', '', 'grid gap-3 sm:grid-cols-2 lg:grid-cols-4');
    for (const [label, value] of metrics) {
      const field = node('div');
      field.append(node('dt', label, 'text-xs text-slate-500'), node('dd', fmt(value), 'font-medium'));
      grid.append(field);
    }
    box.append(node('h3', title, 'text-sm font-semibold'), grid);
  }
  group('С момента применения политики · пакеты', [
    ['FORWARD до NFQUEUE', counts.forward], ['После NFQUEUE', counts.reinjected],
    ['INPUT', counts.input], ['OUTPUT', counts.output]
  ]);
  if (counts.forward != null && counts.reinjected != null && counts.forward !== counts.reinjected) {
    const diff = counts.reinjected - counts.forward;
    box.append(node('p', 'После очереди на '+fmt(Math.abs(diff))+(diff>0 ?
      ' больше. Проверьте сегментацию GSO и объединение GRO.' :
      ' меньше. Проверьте пакеты в обработке, отказы и потери ядра.'), 'text-sm text-amber-700'));
  }
  if (audit) {
    group('С запуска обработчика · аудит транзита', [
      ['Прямое направление', audit.original], ['Ответное направление', audit.reply],
      ['Записано в очередь', audit.committed], ['Потери ядра', audit.kernel_drops],
      ['Отказы', audit.rejected], ['Ошибки', audit.errors],
      ['Выход VPP', audit.vpp_egress], ['Запрещено VPP', audit.vpp_denied],
      ['Сообщения NFQUEUE', audit.queue_seen], ['Разрывы нумерации', audit.queue_breaks],
      ['Сообщения с флагом GSO', audit.gso], ['Переподключения NFQUEUE', audit.rebinds]
    ]);
  }
  box.append(node('p', (state.audit_tickets ? 'Нумерация FORWARD включена.' : 'Нумерация FORWARD выключена.')+
    ' Запись в очередь ещё не подтверждает доставку в ClickHouse.', 'text-sm text-slate-500'));
  const link = node('a', 'Очередь и сверка пакетов в ClickHouse', 'text-link');
  link.href = '#logsettings';
  box.append(link);
  if (audit?.vpp_errors) box.append(node('p', 'Ошибки VPP · '+fmt(audit.vpp_errors), 'text-sm text-amber-700'));
  if (state.audit_ports?.length) {
    const flag = value => value == null ? '—' : value ? 'вкл.' : 'выкл.';
    const rows = state.audit_ports.map(p => {
      const c = p.counters;
      return node('p', p.name+' · RX / TX '+fmt(c.rx_packets)+' / '+fmt(c.tx_packets)+
        ' · отброшено RX / TX '+fmt(c.rx_dropped)+' / '+fmt(c.tx_dropped)+
        ' · GRO '+flag(p.gro)+' · GSO '+flag(p.gso), 'text-sm');
    });
    box.append(node('h3', 'Интерфейсы с момента запуска · включая локальный трафик', 'text-sm font-semibold'), ...rows);
  }
  for (const port of state.audit_xdp || []) {
    box.append(node('p', 'XDP '+port.name+' до FORWARD, с запуска программы · пропущено '+fmt(port.passed)+' · отброшено '+fmt(port.feed_drops+port.manual_drops), 'text-sm'));
  }
}

function resetFlow() {
  renderAuditCounters({});
  flowSession++;
  flowLoading = false;
  flowForm.reset();
  $('flow-counters').hidden = true;
  for (const id of ['flow-rules', 'flow-interfaces', 'flow-status', 'flow-reason', 'flow-excluded', 'flow-draft']) $(id).replaceChildren();
}

setInterval(() => {
  if (!$('page-flow').hidden && !$('app').hidden) void refreshFlow();
}, 3000);
