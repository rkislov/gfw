'use strict';

function uiIcon(name) {
  const paths = {
    lock:'M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3',
    info:'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M12 11v6M12 7v.5',
    shield:'M12 2 3 6v6q0 6 9 10 9-4 9-10V6z M8 12l3 3 5-6',
    menu:'M3 5h18M3 12h18M3 19h18',
    star:'m12 2 3 6.4 7 1-5 5 1.2 7-6.2-3.3-6.2 3.3 1.2-7-5-5 7-1z',
    home:'M3 10 12 3l9 7v11h-7v-7h-4v7H3z',
    system:'M3 6h18M3 12h18M3 18h18M8 4v4M16 10v4M9 16v4',
    network:'M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4',
    firewall:'M2 4h20v16H2zM2 9h20M2 15h20M9 4v5m6 0v6m-6 0v5',
    vpn:'M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3',
    services:'M3 3h18v7H3zM3 14h18v7H3zM7 6.5h2M7 17.5h2',
    chart:'M3 3v18h18M7 16v-5m5 5V6m5 10V9',
    exit:'M10 3H4v18h6M9 12h12m-5-5 5 5-5 5',
    search:'M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0m-2 6 6 6',
    user:'M16 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0M4 21a8 7 0 0 1 16 0',
    refresh:'M20 5v6h-6M4 19v-6h6M20 11A8 8 0 0 0 5 8m-1 5a8 8 0 0 0 15 3',
    add:'M12 4v16M4 12h16', close:'M5 5l14 14M19 5 5 19',
    inspect:'M2 12h5l3-8 4 16 3-8h5', edit:'m4 16 12-12 4 4L8 20H4zM14 6l4 4',
    copy:'M9 9h12v12H9zM15 5V3H3v12h2', delete:'M3 6h18M6 6l1 15h10l1-15M9 6V3h6v3m-5 4v7m4-7v7',
    up:'M5 15l7-7 7 7', down:'M5 9l7 7 7-7', log:'M4 3h16v18H4zM8 8h8M8 12h8M8 16h5',
    on:'M12 2v10M6 5a9 9 0 1 0 12 0', accept:'M4 12l5 5L20 6',
    drop:'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M5 5l14 14', reject:'M5 10h10a5 5 0 0 1 0 10h-3M10 4l-6 6 6 6'
  };
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns,'svg'), path = document.createElementNS(ns,'path');
  svg.setAttribute('viewBox','0 0 24 24');
  svg.setAttribute('aria-hidden','true');
  svg.classList.add('glyph');
  path.setAttribute('d',paths[name]);
  svg.append(path);
  return svg;
}

function directionIcon(kind) {
  if (kind === 'wan' || kind === 'lan') return node('span','→ '+kind.toUpperCase());
  if (kind === 'original' || kind === 'reply') {
    const icon = directionIcon('forward');
    if (kind === 'reply') icon.style.transform = 'scaleX(-1)';
    icon.title = kind === 'reply' ? 'Ответный пакет' : 'Прямой пакет';
    icon.setAttribute('aria-label', icon.title);
    return icon;
  }
  if (!Object.hasOwn(directions,kind)) return node('span',kind || '—');
  const label = directions[kind];
  const icon = node('span','','packet-direction');
  icon.title = label;
  icon.setAttribute('role','img');
  icon.setAttribute('aria-label',label);
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns,'svg');
  svg.setAttribute('viewBox','0 0 48 24');
  svg.setAttribute('aria-hidden','true');
  const box = document.createElementNS(ns,'path');
  box.setAttribute('d','M0 4h18v16H0zM0 9h18M0 15h18M9 4v5m-5 0v6m10-6v6m-5 0v5');
  box.setAttribute('transform','translate(' + ({input:27,output:3,forward:15,redirect:3})[kind] + ' 0)');
  const arrow = document.createElementNS(ns,'path');
  arrow.setAttribute('d',{
    input:'M2 12h20m-6-6 6 6-6 6',
    output:'M26 12h19m-6-6 6 6-6 6',
    forward:'M1 12h10m-4-4 4 4-4 4M37 12h10m-4-4 4 4-4 4',
    redirect:'M26 6h3q5 0 5 5v2q0 5 5 5h7m-5-5 5 5-5 5'
  }[kind]);
  svg.append(box,arrow);
  icon.append(svg);
  return icon;
}

const panelNav = (() => {
  Object.assign(titles, {
    security:['Центр безопасности','Связанные события по IP источника в пределах пяти минут.'],
    access:['Роли и сеансы','Роли дополняют личный кабинет. Права проверяются при каждом запросе.'],
    journal:['Журнал действий','Изменения настроек, входы, выходы и отзыв сеансов.'],
    readiness:['Готовность системы','Целостность хранилищ, свободное место и зависимости шлюза.'],
    nginx:['Nginx','HTTP, HTTPS, потоки TCP и UDP, группы серверов и контроль доступа.'],
    haproxy:['HAProxy','Балансировка HTTP, HTTPS и TCP с проверкой доступности серверов.'],
    plugins:['Плагины','Установленные расширения и каталог.'],
    analytics:['Аналитика трафика',''], ntplog:['Журнал запросов NTP',''],
    routes:['Статические маршруты',''], multiwan:['Шлюзы и Multi-WAN',''], qos:['Управление полосой QoS',''],
    addresses:['Группы адресов','Адреса и сети для многократного использования в правилах.'],
    ports:['Группы сервисов','Протоколы, порты и диапазоны для правил.'],
    nat:['Исходящий NAT','Преобразование адресов источника и исключения.'],
    redirect:['Проброс портов','Входящие подключения к внутренним сервисам.'],
    processing:['Обработка правил',''], changes:['Изменения политики',''],
    ndpi:['Приложения nDPI','Распознавание приложений и управление проверкой транзита на уровне L7.'],
    quarantine:['Карантин IP','Временные блокировки вручную и по событиям Suricata.'],
    diagnose:['Диагностика правил',''], limits:['Срабатывания лимитов',''],
    states:['Состояния соединений',''], logsettings:['Журналирование в ClickHouse','']
  });
  const modules = {
    netdiag:{ping:'Ping',traceroute:'Traceroute',dnslookup:'DNS Lookup',neighbors:'ARP / NDP',liveroutes:'Таблица маршрутов',vpncheck:'Диагностика VPN'},
    network:{assignments:'Назначения и адреса',uplink:'Подключение WAN',vip:'Виртуальные IP',vrrp:'Отказоустойчивость HA',arp:'Статический ARP',cards:'Сетевые карты',network:'Обзор интерфейсов'},
    netservices:{relay:'DHCP Relay',ntp:'Служба времени NTP',ra:'IPv6 RA'},
    dynamic:{frr:'FRRouting',bgp:'BGP',ospf:'OSPFv2',ospf6:'OSPFv3',rip:'RIP / RIPng',isis:'IS-IS',bfd:'BFD',routeMaps:'Фильтры и политики',routeDiag:'Диагностика FRR'},
    routing:{multiwan:'Шлюзы',wanGroups:'Группы шлюзов',wanRules:'Правила маршрутизации',routes:'Статические маршруты'},
    dns:{dns:'Настройки DNS',dnsForward:'Условная пересылка DNS',dnsblocks:'Блокировки DNS',zones:'Локальные зоны',queries:'Запросы DNS'},
    dhcp:{dhcp:'Настройки DHCP',pools:'Пулы и резервации',leases:'Аренды DHCP'},
    wireguard:{wireguard:'Туннели WireGuard',peers:'Пиры и трафик',wgdevice:'Подключить устройство'},
    openvpn:{openvpn:'Экземпляры OpenVPN',ovpnsite:'Site-to-Site',profiles:'Профили клиентов',sessions:'Сеансы OpenVPN',ovpnlog:'Журнал OpenVPN'},
    ipsec:{ipsec:'Туннели IPsec',ikesessions:'Сеансы IKEv2',ikelog:'Журнал IKE'},
    ids:{ids:'Настройки IDS / IPS',idset:'Подписки ET',idspolicy:'Правила и IOC',alerts:'События',ioclog:'Файловые IOC в трафике',ioc:'Проверка файла',idslog:'Журнал Suricata'},
    capture:{capture:'Новый захват',captures:'Сеансы и файлы PCAP'}
  };
  const views = {nginx:'proxy',haproxy:'proxy',backupSchedule:'backups',backupHistory:'backups',qos:'network',redirect:'nat',health:'overview',bandwidth:'overview',running:'monitor',notifications:'monitor',incidents:'monitor'};
  for (const [key,label] of Object.entries({health:'Загрузка системы',bandwidth:'Трафик и XDP',running:'Состояние служб',incidents:'История событий',notifications:'Уведомления и восстановление'})) titles[key]=[label,''];
  for (const [module,items] of Object.entries(modules)) {
    for (const [key,label] of Object.entries(items)) {
      views[key] = ['dns','dhcp'].includes(module) ? 'services' : ['routing','netservices','dynamic'].includes(module) ? 'network' : module;
      if (!titles[key]) titles[key] = [label,''];
    }
  }
  const help = {
    bgp:'Задайте локальную AS и соседей. Проверьте фильтры импорта и экспорта, затем откройте диагностику FRR.',
    frr:'Установите плагин FRR и выберите протоколы. Перед применением проверьте соседей и политику обмена маршрутами.',
    cards:'Профили 1, 10 и 25 Гбит/с задают начальные значения. Проверьте ограничения драйвера перед изменением очередей.',
    users:'Настройте LDAP, Active Directory или RADIUS. Для входа через портал /connect назначьте пользователю группу МСЭ.',
    ndpi:'Выберите приложения, категории и действие в транзитном правиле. Метку QoS свяжите с классом выходного интерфейса.',
    vrrp:'Синхронизация соединений требует conntrackd. Для защиты от двух активных узлов настройте отдельный арбитр. Общий адрес переходит к соседу при потере объявлений VRRP.',
    plugins:'Системные плагины обновляются через APT до версии из пакета GFW. Перед обновлением прокси сохраните копию настроек.',
    quarantine:'Исключите доверенные сети. Автоблокировка учитывает только новые события Suricata на WAN. Ручные действия вступают в силу сразу.',
    firewall:'Проверяйте порядок в списке «Все правила». Фильтр не меняет приоритет. Ненужные столбцы можно скрыть под таблицей.',
    nat:'Выберите строки на странице или все найденные записи. Массовое действие изменит только черновик.',
    redirect:'Проверьте внешний адрес, протокол и порт назначения. Смена поиска сбрасывает выбор строк.',
    pki:'Начните с тестового выпуска. Проверьте домены и срок действия сертификата перед установкой.',
    setup:'Сначала выберите WAN, затем проверьте клиентскую сеть. На последнем шаге сохраняются черновики.',
    readiness:'Проверьте хранилища и свободное место перед обновлением. Проверка копии не меняет конфигурацию.',
    ntplog:'Входящие запросы к шлюзу по UDP/123. Нажмите на адрес клиента, чтобы отобрать его события.',
    ntp:'Серверы задают источники времени шлюза. Подсети определяют, каким клиентам он отвечает.',
    access:'Проверяйте права роли и активные сеансы перед изменением доступа.',
    security:'Выберите источник события и период. Сопоставление выполняется по IP и времени.',
    traffic:'Ищите по названию правила, NAT, SNAT, DNAT или Masquerade. Фильтр «Направление → Срабатывания NAT» оставит только записи правил.',
    updates:'Перед установкой убедитесь, что есть резервная копия и доступ к консоли шлюза.',
    addresses:'Для GeoIP установите базу в ClickHouse и укажите код страны. Выбор строк сохраняется при перелистывании и сбрасывается при новом поиске.',
    ports:'Группа сервисов объединяет порты и диапазоны с одним протоколом. Перед удалением проверьте связи с правилами.',
    diagnose:'Анализ и моделирование используют текущий черновик. Для проверки действующего трафика откройте журнал.',
    qos:'Задайте скорость на выходе из интерфейса. Для ограничения загрузки клиентов выберите LAN, для отдачи — WAN.',
    analytics:'Завершённые соединения и блокировки учитываются отдельно. Источник отчётов — ClickHouse.',
    peers:'Для одного устройства укажите адрес с маской /32 для IPv4 или /128 для IPv6. Для сети укажите её начальный адрес.',
    profiles:'Перед выдачей клиентского профиля проверьте сертификат и способ входа на сервере OpenVPN.',
    ikesessions:'Завершение отдельного сеанса не запрещает повторный вход. Для запрета отзовите доступ.',
    pools:'Диапазон выдачи должен находиться в подсети интерфейса. Исключите адрес шлюза и статические адреса.',
    zones:'Выберите локальную зону, чтобы изменить записи DNS. После сохранения проверьте разрешение имени.',
    leases:'Для постоянного адреса клиента настройте резервацию в соответствующем пуле DHCP.',
    wanRules:'Порядок определяет приоритет правил маршрутизации. После изменения проверьте выбранный шлюз.',
    assignments:'Проверьте назначение портов LAN и WAN до применения сетевой конфигурации.',
    idspolicy:'Выберите категории и действия. В режиме IDS срабатывания регистрируются без блокировки.',
    captures:'Перед выгрузкой проверьте интерфейс и время захвата. Файлы могут содержать конфиденциальные данные.'
  };
  for (const [key,text] of Object.entries(help)) if (titles[key]) titles[key][1]=text;
  const groups = [
    ['home','Главная',{overview:'Дашборд',portal:'Личный кабинет'}],
    ['chart','Отчёты',{security:'Центр безопасности',health:'Система',bandwidth:'Трафик и XDP',analytics:'Аналитика трафика',queries:'Запросы DNS'}],
    ['system','Система',{
      updates:'Обновления', plugins:'Плагины', 'Доступ':{access:'Роли и сеансы',users:'Пользователи и вход'}, 'Конфигурация':{setup:'Мастер подключения',backups:'Резервные копии',backupSchedule:'Расписание копий',backupHistory:'История изменений'},
      'Маршрутизация':modules.routing,'Динамическая маршрутизация':modules.dynamic, 'Производительность':{adapters:'Сетевые адаптеры',sysctl:'Ядро Linux',accelerators:'Ускорители'},'Настройки':{logsettings:'Сбор и ClickHouse'},
      'Доверие':{pki:'Сертификаты и ACME'}, 'Журналы':{journal:'Журнал действий',audit:'Аудит и SIEM'},
      'Диагностика':{readiness:'Готовность системы',running:'Состояние служб',incidents:'История событий',notifications:'Уведомления и восстановление'}
    }],
    ['network','Интерфейсы',{...modules.network,'Диагностика':{...modules.netdiag,...modules.capture}}],
    ['firewall','Межсетевой экран',{
      'Объекты':{objects:'Зоны сети',addresses:'Группы адресов',ports:'Группы сервисов'},
      firewall:'Правила', ndpi:'Приложения nDPI', quarantine:'Карантин IP', NAT:{nat:'Исходящий NAT',redirect:'Проброс портов'},qos:'Управление полосой',
      'Настройки':{processing:'Обработка правил',flow:'Ускорение транзита',xdp:'Фильтрация XDP'},
      'Журналы':{traffic:'Журнал трафика',changes:'Изменения политики'},
      'Диагностика':{states:'Состояния соединений',diagnose:'Проверка правил',limits:'Лимиты подключений'}
    }],
    ['vpn','VPN',{IPsec:modules.ipsec,OpenVPN:modules.openvpn,WireGuard:modules.wireguard}],
    ['services','Службы',{
      'DHCP · GoDHCP':modules.dhcp,relay:modules.netservices.relay, 'NTP':{ntp:modules.netservices.ntp,ntplog:'Журнал запросов NTP'},ra:modules.netservices.ra, 'DNS · GoDNS':{dns:modules.dns.dns,dnsForward:modules.dns.dnsForward,dnsblocks:modules.dns.dnsblocks,zones:modules.dns.zones},
      'Suricata · IDS / IPS':modules.ids,'TLS':{tlslog:'Метаданные TLS',tlsproxy:'HTTPS-инспекция'}, feed:'Security Feed',fess:'Reverse proxy и WAF', nginx:'Nginx', haproxy:'HAProxy'
    }]
  ];
  const related = [
    ['adapters','sysctl','accelerators'],['tlslog','tlsproxy'],['ntp','ntplog'], ['backups','backupSchedule','backupHistory'],
    ...Object.values(modules).filter(items => items !== modules.netservices).map(items => Object.keys(items)),
    ['running','incidents','notifications'], ['health','bandwidth','analytics'], ['objects','addresses','ports'], ['redirect','nat'], ['diagnose','limits'],
    ['processing','flow','xdp','qos'], ['traffic','states','logsettings']
  ];
  const policyPages = new Set(['firewall','ndpi','quarantine','objects','addresses','ports','nat','redirect','processing','changes','flow','diagnose']);
  const mobile = matchMedia('(max-width: 900px)');
  const menu = $('navigation'), search = $('nav-search'), results = $('nav-results');
  let pages = new Map(), current, favorites, storageKey, index, favoriteGroup;
  for (const el of document.querySelectorAll('[data-icon]')) el.prepend(uiIcon(el.dataset.icon));
  for (const button of document.querySelectorAll('[data-close]')) button.onclick = () => button.closest('dialog').close();

  function group(parent, label, icon) {
    const details = node('details','',icon ? 'navigation-group' : 'subgroup');
    const summary = node('summary',label);
    if (icon) summary.prepend(uiIcon(icon));
    details.append(summary);
    parent.append(details);
    return details;
  }
  function link(parent, key, label) {
    const a = node('a',label,'nav');
    a.href = '#' + key;
    a.dataset.page = key;
    parent.append(a);
    return a;
  }
  function fill(parent, entries, path) {
    for (const [key,label] of Object.entries(entries)) {
      if (typeof label === 'object') {
        fill(group(parent,key),label,[...path,key]);
      } else if (key === 'portal' ? currentAccount.personal : canView(key)) {
        const a = link(parent,key,label);
        pages.set(key,{a,label,path,full:[...path,label].join(' / ')});
      }
    }
  }
  function drawFavorites() {
    favoriteGroup.querySelectorAll('a').forEach(el => el.remove());
    for (const key of favorites) {
      if (pages.has(key)) link(favoriteGroup,key,pages.get(key).label);
    }
    favoriteGroup.hidden = !favoriteGroup.querySelector('a');
    const active = favorites.has(current);
    $('favorite').setAttribute('aria-pressed',String(active));
    $('favorite').title = active ? 'Убрать из избранного' : 'Добавить в избранное';
    $('favorite').setAttribute('aria-label',$('favorite').title);
    for (const a of menu.querySelectorAll('.nav')) {
      if (a.dataset.page === current) a.setAttribute('aria-current','page');
      else a.removeAttribute('aria-current');
    }
  }
  function start(me) {
    pages.clear();
    menu.replaceChildren();
    storageKey = 'gfw.favorites.' + me.user;
    try { favorites = new Set(JSON.parse(localStorage.getItem(storageKey) || '[]')); }
    catch { favorites = new Set(); }
    favoriteGroup = group(menu,'Избранное','star');
    favoriteGroup.open = true;
    for (const [icon,label,items] of groups) {
      const section = group(menu,label,icon);
      fill(section,items,[label]);
      for(const d of section.querySelectorAll('details'))if(!d.querySelector('a'))d.remove();
      if (!section.querySelector('a')) section.remove();
    }
    document.querySelector('.brand').href = isAdmin() ? '#overview' : '#portal';
    $('pending-change').hidden = true;
    $('change-indicator').hidden = true;
    closeSearch();
  }
  function show(key) {
    current = key;
    const entry = pages.get(key);
    if (entry) {
      for (const section of menu.querySelectorAll('details')) {
        if (section !== favoriteGroup) section.open = section.contains(entry.a);
      }
      $('page-breadcrumb').textContent = entry.path.join(' / ');
      document.title = titles[key][0] + ' · GFW';
    }
    if (entry && menu.clientHeight) {
      const row = entry.a.getBoundingClientRect(), box = menu.getBoundingClientRect();
      if (row.top < box.top || row.bottom > box.bottom) entry.a.scrollIntoView({block:'nearest'});
    }
    const tips={
      diagnose:'Выберите сервис и задайте интерфейсы. Модель проверяет черновик без отправки пакета. Для XDP и QoS используются данные узла. Для проверки L7 укажите известное приложение или имя узла.',
      qos:'Выберите выходной интерфейс и укажите доступную скорость канала. Сверьте метку приложения с правилами nDPI и проверьте счётчики под нагрузкой.',
      ndpi:'Порядок групп влияет на решение. Для профилей по домену требуется видимый SNI или HTTP Host. Проверьте результат в журнале трафика.',
      vrrp:'Сверьте роли обоих узлов и доступность арбитра. Перед проверкой переключения убедитесь, что есть доступ к каждому узлу по собственному адресу.',
      frr:'Сначала проверьте состояние соседей, затем наличие нужного префикса в таблице маршрутов. Сверьте его с политиками Multi-WAN.',
      adapters:'Перед изменением параметров сетевой карты проверьте поддержку драйвера и сохраните доступ к панели через другой интерфейс.',
      quarantine:'Автоблокировка требует работающей Suricata и отключённого ускорения транзита. Порог 2 охватывает события важности 1 и 2. Снятие блокировки доступно в таблице активных адресов.',
      addresses:'Выберите источник в редакторе группы и проверьте число сетей до сохранения. Если обновление завершится ошибкой, продолжит действовать последний успешный список.',
      ports:'Флажок в заголовке выбирает страницу. Для выбора на всех страницах нажмите «Выбрать все найденные». Поиск и смена размера страницы сбрасывают выбор.',
      nat:'При перелистывании выбор сохраняется. Перед массовым изменением проверьте число записей в подтверждении. Действующие правила изменятся только после применения.',
      redirect:'Для перенаправления проверьте адрес внутреннего сервера и порт. Список пробросов и исходящий NAT запоминают видимые столбцы отдельно.',
      updates:'После успешного обновления GFW проверьте доступность совместимых версий в разделе «Плагины». Обновляйте прокси в период низкой нагрузки.',
      security:'Нажмите на IP, чтобы показать связанные события. Для сравнения журналов включите фильтр совпадений. XDP передаёт только суммарные счётчики.',
      plugins:'Установите нужный плагин и нажмите «Открыть». Расширение задаёт фильтры. Удаление сохраняет журналы и настройки служб.',
      analytics:'Выберите группировку и нажмите «Построить». Нажмите на строку или страну на карте, чтобы увидеть динамику. Интерфейсы и правила доступны для блокировок NFLOG.',
      traffic:'Нажмите IP, порт или правило для быстрого фильтра. Наведите указатель на флаг страны для расшифровки. Страна определяется локально, если установлена база GeoIP.',
      access:'Создайте роль и выберите обычные учётные записи. Изменения вступят в силу при следующем запросе. Чтобы обновить меню, перезагрузите страницу.',
      readiness:'Если проверка копии не прошла, сохраните исходный архив и выберите другую копию. Скачайте отчёт для сравнения после восстановления.',
      idspolicy:'В блоке «Файловые IOC» выберите последний снимок iocs.json. Для регулярной загрузки включите автообновление. Сохраните, проверьте, примените и подтвердите изменения.',
      firewall:'Правила проверяются сверху вниз. Перетаскивайте строки за маркер. Проверьте изменения перед применением и подтвердите доступ до истечения таймера.',
      backups:'Проверка архива сверяет подпись, пароль и совместимость без применения. После восстановления подтвердите доступ до окончания отсчёта.'
    };
    const box=$('context-help');
    box.open=false;box.hidden=!tips[key];box.querySelector('p').textContent=tips[key]||'';
    $('page-description').hidden = !titles[key][1];
    drawFavorites();
    closeSearch();
    if (mobile.matches) toggleMenu(false);
    for (const d of document.querySelectorAll('dialog[open]')) d.close();
    window.scrollTo(0,0);
    const siblings = related.find(keys => keys.includes(key)) || [];
    const tabs = $('related-pages');
    tabs.replaceChildren();
    for (const id of siblings) {
      if (!pages.has(id)) continue;
      const a = link(tabs,id,pages.get(id).label);
      if (id === key) a.setAttribute('aria-current','page');
    }
    tabs.hidden = !tabs.childElementCount;
    $('policy-bar').hidden = !policyPages.has(key);
    updatePolicy();
    const view = Object.hasOwn(views,key) ? views[key] : key;
    for (const el of $('page-' + view).querySelectorAll('[data-view]')) {
      el.hidden = !el.dataset.view.split(' ').includes(key);
    }
    if (view === 'network') {
      const service = Object.hasOwn(modules.netservices,key);
      $('network-heading').textContent = service ? 'Изменения общей сетевой конфигурации' : 'Настройка сети';
      $('network-lan').hidden = service;
      $('page-network').classList.toggle('clock-view', key === 'ntp');
      if (key === 'ntp') $('network-heading').textContent = 'Сетевая ревизия';
    }
    if (view === 'overview') $('page-overview').dataset.report = key;
    return view;
  }
  function updatePolicy() {
    const pending = firewallState?.pending;
    const active = firewallState?.confirmed_revision;
    const saved = snapshot?.revision;
    const unapplied = !!saved && firewallState?.enabled && saved > (active || 0) && (active || saved > 1);
    const confirmed = !!saved && active === saved;
    $('dirty').textContent = pending?.kind === 'firewall' ? 'Проверьте доступ к панели' : savingPolicy ? 'Сохранение…' :
      dirty ? 'Есть несохранённые изменения' : unapplied ? 'Изменения не применены' : confirmed ? 'Изменений нет' : 'Политика';
    $('apply').title = dirty ? 'Сначала сохраните изменения' : !firewallState?.enabled ? 'Для применения нужен Linux-агент' :
      confirmed ? 'Эта ревизия уже подтверждена' : 'Временно применить сохранённую политику с автоматическим откатом';
    $('policy-bar').classList.toggle('changed',!!(dirty || unapplied || pending?.kind === 'firewall'));
    $('policy-revisions').textContent = revisionLabel(saved, firewallState);
    const indicator = $('change-indicator');
    indicator.hidden = !isAdmin() || !(pending || dirty || unapplied);
    indicator.textContent = pending ? 'Ожидает подтверждения' : dirty ? 'Не сохранено' : 'Не применено';
    indicator.href = '#' + ({network:'network',services:'dns',ids:'ids',openvpn:'openvpn',ipsec:'ipsec',xdp:'xdp',wireguard:'wireguard'}[pending?.kind] || 'changes');
  }
  $('favorite').onclick = () => {
    if (favorites.has(current)) favorites.delete(current); else favorites.add(current);
    try { localStorage.setItem(storageKey,JSON.stringify([...favorites])); } catch {}
    favoriteGroup.open = true;
    drawFavorites();
  };
  function toggleMenu(open) {
    $('app').classList.toggle('menu-open',open);
    $('app').classList.toggle('menu-collapsed',!open && !mobile.matches);
    $('nav-mask').hidden = !open || !mobile.matches;
    $('nav-toggle').setAttribute('aria-expanded',String(open));
  }
  $('nav-toggle').onclick = () => toggleMenu($('nav-toggle').getAttribute('aria-expanded') !== 'true');
  $('nav-mask').onclick = () => toggleMenu(false);
  menu.onclick = e => { if (mobile.matches && e.target.closest('a')) toggleMenu(false); };
  mobile.addEventListener('change',() => toggleMenu(!mobile.matches));
  toggleMenu(!mobile.matches);
  function closeSearch() {
    search.value = '';
    results.hidden = true;
    results.replaceChildren();
    search.setAttribute('aria-expanded','false');
    search.removeAttribute('aria-activedescendant');
  }
  function select(i) {
    const options = [...results.querySelectorAll('a')];
    if (!options.length) return;
    index = (i + options.length) % options.length;
    options.forEach((a,j) => a.setAttribute('aria-selected',String(index === j)));
    search.setAttribute('aria-activedescendant',options[index].id);
    options[index].scrollIntoView({block:'nearest'});
  }
  // Index static label text only. Never read field values or dynamic options.
  const settings = new Map();
  for (const key of Object.keys(titles)) {
    const page=$('page-'+(views[key] || key));
    const labels=[];
    for (const el of page?.querySelectorAll('label,legend,h2') || []) {
      const group=el.closest('[data-view]');
      if(group && !group.dataset.view.split(' ').includes(key)) continue;
      for(const child of el.childNodes) if(child.nodeType===3) labels.push(child.textContent.trim());
    }
    settings.set(key,[key,...titles[key],...labels].join(' ').toLowerCase());
  }
  search.oninput = () => {
    const q = search.value.trim().toLowerCase();
    if (!q) return closeSearch();
    search.removeAttribute('aria-activedescendant');
    results.replaceChildren();
    for (const [key,item] of pages) {
      const haystack=item.full.toLowerCase()+' '+(settings.get(key)||'');
      if (!q.split(/\s+/).every(word=>haystack.includes(word))) continue;
      const a = link(results,key,item.full);
      a.setAttribute('role','option');
      a.id = 'suggest-' + key;
    }
    if (!results.childElementCount) results.append(node('p','Ничего не найдено','p-3'));
    results.hidden = false;
    search.setAttribute('aria-expanded','true');
    select(0);
  };
  search.onkeydown = e => {
    if (results.hidden) return;
    if (e.key === 'Enter') results.querySelector('[aria-selected="true"]')?.click();
    if (['ArrowDown','ArrowUp'].includes(e.key)) {
      e.preventDefault();
      select(index + (e.key === 'ArrowDown' ? 1 : -1));
    }
  };
  results.onclick = event => {
    const item = event.target.closest('a');
    if (!item) return;
    event.preventDefault();
    location.hash = item.dataset.page;
    search.blur();
    closeSearch();
  };
  document.addEventListener('pointerdown', e => { if (!e.target.closest('#quick-find')) closeSearch(); });
  document.addEventListener('keydown', e => {
    if (e.key !== 'Escape') return;
    closeSearch();
    if (mobile.matches) toggleMenu(false);
  });
  return {start,show,updatePolicy};
})();
