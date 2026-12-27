'use strict';

const addressSources = (() => {
  const form = $('address-form'), family = form.elements.family;
  const country=$('source-country');
  const picker = $('source-kind'), url = $('source-url'), file = $('source-file');
  const review = $('source-review'), attach = $('source-attach');
  const save = form.querySelector('[type=submit]');
  let sources = [], preview, request, replacing, history = [], groupID;
  function lastCheck(src,group,ipFamily) {
    return history.find(h => h.group === group && h.family === ipFamily && h.name === src.name && h.kind === src.kind);
  }
  function refreshText(src,group,ipFamily) {
    const interval = src.interval_minutes;
    if (!interval) return '';
    const entry = lastCheck(src,group,ipFamily);
    const fmt = t => new Date(t).toLocaleString('ru-RU',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'});
    if (!entry) return 'Ожидает первой проверки';
    const due = Date.parse(entry.attempt) + interval * 60000;
    const next = due > Date.now() ? 'Следующая проверка ' + fmt(due) : 'Ожидает проверки';
    const last = entry.success ? 'Успешно ' + fmt(entry.success) + (entry.registry_updated_at ? ' · Проверен реестр от ' + new Date(entry.registry_updated_at).toLocaleDateString('ru-RU',{timeZone:'UTC'}) : '') : '';
    return [last,entry.error && ('Ошибка ' + fmt(entry.attempt) + ' · ' + entry.error),next].filter(Boolean).join(' · ');
  }
  function showStatus() {
    for (const [i,src] of sources.entries()) {
      const field = $('source-status-' + i);
      if (!field) continue;
      field.textContent = refreshText(src, groupID, family.value);
      field.classList.toggle('source-failure',!!lastCheck(src,groupID,family.value)?.error);
      field.hidden = !field.textContent;
    }
    $('source-auto-note').hidden = !sources.some(src => src.interval_minutes);
  }
  async function poll() {
    if ($('page-addresses').hidden || $('app').hidden || !isAdmin()) return;
    const user = currentAccount;
    try {
      const result = await api('/policy/address-sources');
      if (user !== currentAccount || !Array.isArray(result)) return;
      history = result;
      showStatus();
      $('source-health').hidden = true;
      if (!snapshot) return;
      const active = snapshot.config.address_groups.filter(g => g.sources?.some(src => src.interval_minutes));
      if (!active.length) return;
      const failed = active.filter(g => g.sources.some(s => s.interval_minutes && lastCheck(s,g.id,g.family)?.error));
      const note = $('source-health');
      note.hidden = false;
      note.classList.toggle('source-failure',!!failed.length);
      note.textContent = failed.length ? 'Не удалось обновить источники в группах «' + failed.map(g=>g.name).join('», «') + '». Откройте группу для подробностей.' :
        firewallState?.pending || (firewallState?.enabled && snapshot.revision !== firewallState.confirmed_revision) ?
        'Автообновление ждёт подтверждения политики.' : 'Групп с автообновлением · ' + active.length;
    } catch {
      $('source-health').hidden = false;
      $('source-health').textContent = 'Не удалось проверить состояние автообновления.';
    }
  }
  setInterval(poll,30000);
  function schedule(src,i) {
    const controls = node('div','','source-schedule');
    const toggle = node('input','');
    toggle.type = 'checkbox';
    toggle.checked = !!src.interval_minutes;
    const label = node('label','');
    label.append(toggle,'Автообновление');
    const minutes = node('input','');
    minutes.type = 'number';
    minutes.min = '5';
    minutes.max = '10080';
    minutes.required = true;
    minutes.value = src.interval_minutes || 60;
    minutes.setAttribute('aria-label','Интервал в минутах · ' + src.name);
    const period = node('label','Каждые ');
    period.append(minutes,' мин');
    minutes.disabled = period.hidden = !toggle.checked;
    function update() {
      minutes.disabled = period.hidden = !toggle.checked;
      src.interval_minutes = toggle.checked ? minutes.valueAsNumber || 0 : 0;
      showStatus();
    }
    toggle.onchange = minutes.oninput = update;
    const state = node('small','','source-status');
    state.id = 'source-status-' + i;
    controls.append(label,period,state);
    return controls;
  }
  function summary(group) {
    const manual = group.networks.slice(0,4).join(', ');
    const labels = (group.sources || []).map(s => name(s) + registry(s) + ' (' + s.count.toLocaleString('ru-RU') + (s.interval_minutes ? ', каждые ' + s.interval_minutes + ' мин' : '') + ')');
    if (manual) labels.push(manual + (group.networks.length > 4 ? ' …' : ''));
    return [group.family === 'ipv4' ? 'IPv4' : 'IPv6',...labels].join(' · ');
  }
  function status(text, error = false) {
    review.hidden = false;
    $('source-message').textContent = text;
    review.classList.toggle('source-error',error);
    attach.hidden = !preview;
    save.disabled = !!preview || !!request;
  }
  function cancel() {
    request?.abort();
    request = preview = replacing = null;
    review.hidden = true;
    attach.hidden = true;
    save.disabled = false;
    $('source-read').disabled = false;
  }
  const networks=$('source-public'), base='https://feed.kislovs.ru/feeds/v1/networks/';
  const names=new Map(Object.entries({
    rkn:'Список блокировок РКН',local:'Локальные сети',telegram:'Telegram',google:'Google',youtube:'YouTube',rutube:'RUTUBE',
    max:'MAX',yandex:'Яндекс',mailru:'Mail.ru',vk:'ВКонтакте',whatsapp:'WhatsApp',discord:'Discord',github:'GitHub'
  }));
  function name(src){
    if(src.kind!=='https'||!src.name.startsWith(base)||!src.name.endsWith('.txt'))return src.name;
    return names.get(src.name.slice(base.length,-4))||src.name;
  }
  function registry(src){
    if(src.name!==base+'rkn.txt')return '';
    if(!src.registry_updated_at)return ' · Дата реестра неизвестна';
    const date=new Date(src.registry_updated_at);
    return ' · Снимок от '+date.toLocaleDateString('ru-RU',{timeZone:'UTC'})+(Date.now()-date>7*86400000?' · Старше 7 дней':'');
  }
  const catalogStatus=$('source-catalog-status');
  let loading=false,loaded=false;
  async function catalog(){
    if(loading||loaded)return;
    loading=true;
    catalogStatus.hidden=true;
    try{
      for(const item of await api('/policy/public-networks')){
        if(names.has(item.id))continue;
        names.set(item.id,item.name);
        networks.add(new Option(item.name,item.id));
      }
      loaded=true;
     }catch{
      catalogStatus.textContent='Каталог feed.kislovs.ru недоступен. Показаны встроенные названия. Перед добавлением проверьте загрузку адресов.';
      catalogStatus.hidden=networks.hidden;
    }
    finally{loading=false;}
  }
  for(const [key,value] of names)networks.add(new Option(value,key));
  networks.onchange=changeKind;
  function changeKind() {
    cancel();
    networks.hidden=networks.disabled=picker.value!=='public';
    if(!networks.hidden) void catalog(); else catalogStatus.hidden=true;
    country.hidden=country.disabled=picker.value!=='geoip';
    file.hidden = file.disabled = picker.value !== 'file';
    url.hidden = url.disabled = picker.value !== 'https';
    $('source-hint').textContent = picker.value==='public'?
      'Отдельный запрос на feed.kislovs.ru без ключа. '+(networks.value==='rkn'?'До 32 МиБ. Создайте отдельные группы для IPv4 и IPv6. Снимки старше 7 дней не подключаются.':
      networks.value==='local'?'Частные, loopback и link-local сети без CGNAT.':'Сети сервисов могут пересекаться. DNS-снимки и общие CDN не дают точного соответствия приложению.'):
      picker.value==='geoip'?'Две буквы кода страны. Сети из ClickHouse попадут в эту группу. Выберите группу в правиле как источник или назначение.':picker.value === 'feed' ?
      'Первый импорт использует загруженный список feed.kislovs.ru. По расписанию группа получает свежий ips.txt напрямую.' :
      'До 8 МиБ. Один IP или CIDR на строку. Для комментария используйте # или точку с запятой.' +
      (picker.value === 'https' ? ' Нужна прямая открытая ссылка без ключей и параметров. Адрес сохранится в настройках.' : '');
  }
  function render() {
    family.disabled = sources.length > 0;
    family.title = sources.length ? 'Для смены семейства удалите подключённые списки' : '';
    const list = $('address-sources');
    list.hidden = !sources.length;
    list.replaceChildren(...sources.map((src,i) => {
      const row = node('div','','source-row');
      row.append(node('span',(src.kind==='geoip'?'GeoIP · ':'')+name(src)+registry(src)),node('strong','Записей · ' + src.count.toLocaleString('ru-RU')));
      row.append(iconButton('refresh','Обновить · ' + src.name,() => {
        picker.value = src.kind;
        if(src.kind==='geoip')country.value=src.name;
        changeKind();
        if (src.kind === 'https') url.value = src.name;
        if (src.kind === 'file') {
          file.value = '';
          replacing = src;
          file.click();
        } else void read();
      }));
      row.append(iconButton('delete','Убрать из группы · ' + src.name,() => {
        cancel();
        sources.splice(i,1);
        render();
      }));
      if (src.kind !== 'file') row.append(schedule(src,i));
      return row;
    }));
    showStatus();
  }
  async function read() {
    const target = replacing;
    cancel();
    const preset=picker.value==='public';
    const kind = preset?'https':picker.value;
    const params = new URLSearchParams({kind,family:family.value});
    if (kind === 'feed' && sources.some(s => s.kind === 'feed' && s.interval_minutes)) params.set('live','1');
    if(kind==='geoip')params.set('country',country.value.trim().toUpperCase());
    let body;
    if (kind === 'file') {
      body = file.files[0];
      if (!body || body.size > 8*1024*1024) return status('Выберите текстовый файл до 8 МиБ.',true);
      params.set('name',body.name);
    } else if (kind === 'https') {
      body = preset?base+networks.value+'.txt':url.value.trim();
      if (!body || (!preset&&!url.reportValidity())) return status('Укажите прямую ссылку HTTPS.',true);
    }
    const controller = new AbortController();
    request = controller;
    $('source-read').disabled = true;
    status('Загрузка и проверка адресов…');
    try {
      const result = await api('/policy/address-source?' + params,{
        method:'POST',headers:{'Content-Type':'text/plain'},body,signal:controller.signal
      });
      if (request !== controller) return;
      request = null;
      const source = result.source;
      const existing = sources.find(s => s.kind === source.kind && s.name === source.name);
      if (target && existing && target !== existing) return status('Такой файл уже добавлен. Выберите другое имя.',true);
      const previous = target || existing;
      if (result.warning) return status(result.warning + ' · Загружено записей ' + source.count.toLocaleString('ru-RU') + '. Снимок не подключён.',true);
      if (previous && source.registry_updated_at) {
        const checked = lastCheck(previous,groupID,family.value)?.registry_updated_at;
        if ([previous.registry_updated_at,checked].some(stamp => Date.parse(source.registry_updated_at) < Date.parse(stamp))) {
          return status('Реестр РКН старше ранее полученного снимка.',true);
        }
      }
      if (source.data === previous?.data && source.registry_updated_at === previous.registry_updated_at) return status('Список уже подключён. Изменений нет.');
      if (!previous && sources.length === 16) return status('В группе уже 16 источников.',true);
      preview = source;
      replacing = previous;
      attach.textContent = previous ? 'Заменить снимок' : 'Добавить в группу';
      status([name(source)+registry(source), 'Записей ' + (previous ? previous.count.toLocaleString('ru-RU') + ' → ' : '') + source.count.toLocaleString('ru-RU'),
        'Пропущено адресов другого семейства ' + result.other, 'Повторов ' + result.duplicates].join(' · ') +
        '\n' + result.sample.join(', ') + (source.count > result.sample.length ? ' …' : ''));
    } catch (e) {
      if (request !== controller) return;
      request = null;
      status(e.message,true);
    } finally {
      if (!request) $('source-read').disabled = false;
    }
  }
  attach.onclick = () => {
    if (!preview) return;
    if(!form.elements.name.value.trim()&&name(preview)!==preview.name)form.elements.name.value=name(preview);
    const i = sources.indexOf(replacing);
    if (replacing?.interval_minutes) preview.interval_minutes = replacing.interval_minutes;
    else delete preview.interval_minutes;
    if (i < 0) sources.push(preview);
    else sources[i] = preview;
    cancel();
    country.value=file.value=url.value='';
    render();
  };
  picker.onchange = changeKind;
  family.onchange = cancel;
  country.oninput=url.oninput=cancel;
  file.oncancel = cancel;
  file.onchange = () => { if (file.files.length) void read(); };
  $('source-read').onclick = read;
  $('source-cancel').onclick = cancel;
  $('address-editor').addEventListener('close',() => {
    cancel();
    family.disabled = false;
    sources = [];
    country.value=file.value=url.value='';
  });
  function open(group) {
    groupID = group?.id;
    sources = (group?.sources || []).map(src => ({...src}));
    void poll();
    changeKind();
    render();
  }
  function build(data) {
    if (request || preview) return null;
    const networks = splitValues(data.get('networks'));
    if (!sources.length && !networks.length) {
      status('Добавьте источник или укажите IP и подсети.',true);
      return null;
    }
    const result = {family:family.value,networks,sources:[...sources]};
    const groups = snapshot.config.address_groups.filter(g => g.id !== data.get('id'));
    const draft = {...snapshot.config,address_groups:[...groups,result]};
    if (new Blob([JSON.stringify(draft)]).size > 2*1024*1024-2048) {
      status('Суммарный размер политики с этим списком превышает лимит агента 2 МиБ. Сократите состав группы.',true);
      return null;
    }
    return result;
  }
  return {open,build,summary,poll};
})();
