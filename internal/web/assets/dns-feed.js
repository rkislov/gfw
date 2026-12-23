'use strict';

const dnsBlocks = (() => {
  const enabled = $('dns-feed-enable'), auto = $('dns-feed-auto'), exceptions = $('dns-exceptions');
  const latest = () => feedState?.entries.find(entry => entry.name === 'domains.txt');
  const number = n => n.toLocaleString('ru-RU');
  const list = () => serviceSplit(exceptions.value);
  let snapshot, pin = '', request = 0;

  function load(next) {
    if (!next || next === snapshot) return;
    snapshot = next;
    pin = '';
    enabled.checked = !!next.dns_feed?.enabled;
    auto.checked = !!next.dns_feed?.auto;
    exceptions.value = (next.dns_feed?.exceptions || []).join('\n');
    render();
  }

  function render() {
    const saved = snapshot?.dns_feed, current = servicesState?.security_feed;
    const running = servicesState?.runtime?.dns_running;
    const confirmed = snapshot && servicesState?.confirmed_revision === snapshot.revision;
    const active = running && servicesState.runtime.dns_filter;
    const hash = pin || (confirmed && saved?.auto ? current?.sha256 : saved?.sha256);
    const file = latest(), hours = feedState?.interval_hours;
    const locked = !snapshot || servicesBusy;
    enabled.disabled = exceptions.disabled = locked;
    auto.disabled = locked || !enabled.checked;
    $('dns-ex-count').textContent = list().length;
    $('dns-download').disabled = feedBusy || !feedState?.has_key;
    $('dns-use-latest').hidden = !enabled.checked || !file || file.sha256 === hash;
    $('dns-use-latest').disabled = locked || feedBusy;
    $('dns-schedule').textContent = !feedState ? 'Расписание недоступно.' :
      hours ? 'Загрузка каждые ' + hours + ' ч.' : 'Загрузка только вручную.';
    const date = feedState?.success_at ? new Date(feedState.success_at).toLocaleString('ru-RU') : '';
    $('dns-latest').textContent = file ?
      ['domains.txt','Доменов ' + number(file.count),date,file.sha256.slice(0,12)].filter(Boolean).join(' · ') :
      'Загрузите domains.txt в разделе Security Feed.';
    $('dns-feed-draft').textContent = (servicesDirty ? 'В редакторе' : confirmed ? 'Подтверждено' : 'В черновике') +
      ' · ' + (enabled.checked ? (hash?.slice(0,12) || 'Снимок не выбран') +
        (auto.checked ? ' · Автообновление' : ' · Закреплённый снимок') : 'Фильтр выключен');
    $('dns-feed-warning').textContent = [
      feedBusy ? 'Операция с подпиской выполняется…' : $('feed-error').textContent || feedState?.error,
      feedState?.dns_error,
      feedState?.stale ? 'Загруженный снимок устарел.' : '',
      enabled.checked && !snapshot?.config.dns.enabled ? 'Для фильтрации включите DNS.' : '',
      enabled.checked && auto.checked && !hours ? 'Настройте интервал загрузки в Security Feed.' : '',
      servicesState?.pending?.kind === 'services' ? 'Новые настройки DNS ожидают подтверждения.' : ''
    ].filter(Boolean).join(' ');
    $('dns-filter-status').textContent = !servicesState?.enabled ? 'Нет данных' : !running ? 'DNS остановлен' : active ? 'Включён' : 'Выключен';
    $('dns-filter-status').dataset.on = String(!!active);
    $('dns-active-count').textContent = running ? number(active?.count || 0) : '—';
    const metrics = running ? servicesState.runtime : null;
    $('dns-total').textContent = metrics ? number(metrics.queries || 0) : '—';
    $('dns-block-total').textContent = metrics ? number(metrics.blocked || 0) : '—';
    $('dns-block-share').textContent = metrics?.queries ?
      (metrics.blocked / metrics.queries).toLocaleString('ru-RU',{style:'percent',maximumFractionDigits:2}) : '—';
    $('dns-active').textContent = (active ? 'Снимок ' + active.sha256.slice(0,12) +
      ' · Исключений ' + active.exceptions + ' · ' : '') + 'Статистика с запуска DNS.';
  }

  function edit() {
    servicesMark();
    render();
  }
  enabled.onchange = () => {
    if (enabled.checked && !snapshot.dns_feed?.enabled) pin = latest()?.sha256 || '';
    edit();
  };
  auto.onchange = () => {
    if (auto.checked && latest()) pin = latest().sha256;
    edit();
  };
  exceptions.oninput = edit;
  $('dns-use-latest').onclick = () => {
    pin = latest().sha256;
    edit();
  };
  $('dns-download').onclick = async () => {
    await runFeedAction(() => api('/feed/refresh',{method:'POST',body:'{}'}),'Загрузка и проверка данных…');
    if (!snapshot) return;
    if (enabled.checked && !snapshot.dns_feed?.enabled && !pin) pin = latest()?.sha256 || '';
    await servicesPoll();
  };

  function payload() {
    return {...snapshot.config,dns_feed:{
      enabled:enabled.checked,auto:enabled.checked && auto.checked,
      exceptions:list(),sha256:enabled.checked ? pin : ''
    }};
  }

  function options(show) {
    $('dns-feed-options').hidden = !show;
    $('dns-show-options').setAttribute('aria-expanded',String(show));
    $('dns-show-options').textContent = show ? 'Свернуть настройки' : 'Исключения и настройки';
  }
  $('dns-show-options').onclick = () => options($('dns-feed-options').hidden);

  function allow(domain) {
    const button = node('button','В исключения','ops-action');
    button.type = 'button';
    button.title = 'Разрешить ' + domain + ' и его поддомены';
    button.onclick = () => {
      if (!snapshot || servicesBusy) return;
      const names = list();
      if (!names.includes(domain)) {
        if (names.length >= 256) return message('Достигнут предел в 256 исключений DNS.');
        exceptions.value = [...names,domain].join('\n');
        edit();
      }
      options(true);
      exceptions.focus();
      exceptions.scrollTop = exceptions.scrollHeight;
    };
    return button;
  }

  async function refresh() {
    const id = ++request;
    try {
      const report = await api('/services/dns-blocks');
      if (id !== request) return;
      if (location.hash !== '#dnsblocks') return;
      const rows = (report.items || []).map(item => {
        const name = item.name.replace(/\.$/,'');
        const target = item.target?.replace(/\.$/,'');
        const domain = (target || name).toLowerCase();
        return [new Date(item.time).toLocaleString('ru-RU'),item.client,name,item.type,
          target ? 'CNAME → ' + target : 'NXDOMAIN',/^[a-z0-9.-]+$/.test(domain) ? allow(domain) : '—'];
      });
      policyTable('dns-block-table',['Время','Клиент','Домен','Тип','Блокировка','Действие'],rows,'Блокировок DNS пока нет.');
    } catch (error) {
      if (id !== request) return;
      $('dns-block-table').textContent = error.message;
    }
  }
  $('dns-block-refresh').onclick = refresh;
  function reset() {
    request++;
    snapshot = null;
    exceptions.value = '';
    enabled.checked = auto.checked = false;
    $('dns-block-table').replaceChildren();
    for (const key of ['dns-total','dns-block-total','dns-block-share']) $(key).textContent = '—';
  }
  return {load,render,payload,reset,refresh,options};
})();
