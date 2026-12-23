const previews = {
  firewall: ['Таблица правил GFW для LAN', document.querySelector('#info').textContent],
  ntp: ['Выбранный сервер chrony, смещение часов и подсети клиентов NTP в GFW', 'В таблице источников видно, какой сервер выбрала chrony. Для синхронизации только шлюза оставьте список клиентских подсетей пустым.'],
  multiwan: ['Состояние основного и резервного шлюзов в GFW', 'Следите за доступностью шлюзов, задержкой и долей TCP-проверок без ответа. На снимке показаны два демонстрационных канала.'],
  diagnostics: ['Проверка доступности узла через wan0 в центре диагностики GFW', 'Сравните задержку и потери на разных интерфейсах. Для проверки маршрута откройте Traceroute. Узел и интерфейс сохранятся.'],
  'dashboard-xdp': ['Дашборд GFW с графиком XDP', 'Следите за загрузкой шлюза, входящим и исходящим трафиком, блокировками XDP и подключениями VPN.'],
  updates: ['Центр обновлений GFW с тестовым выпуском', 'Выберите канал, изучите изменения и задайте срок подтверждения. На снимке показан учебный пример с тестовой версией rc.1.'],
  backups: ['Резервные копии конфигурации GFW', 'Создайте зашифрованную копию или импортируйте архив. На соседних вкладках можно задать расписание и сравнить ревизии модулей.'],
  monitor: ['Состояние служб и счётчики XDP', 'Проверяйте работу служб и настраивайте восстановление. В строке интерфейса видны потери RX и TX, блокировки по фиду и ручным правилам XDP.'],
  et: ['Подписки Emerging Threats', 'Выбирайте категории ET Open или ET Pro, задавайте действия и интервал обновления сигнатур и файловых IOC.'],
  traffic: ['Поиск по журналу трафика', 'Ищите соединения и срабатывания правил по IP, сети, порту или протоколу. Объединяйте несколько условий поиска.']
};
const buttons = document.querySelectorAll('.tabs button');
for (const tab of buttons) tab.addEventListener('click', () => {
  for (const other of buttons) other.setAttribute('aria-pressed',String(tab===other));
  const key=tab.dataset.page;
  const url = 'img/'+key+'.png';
  const picture=document.querySelector('#screen');
  picture.alt=previews[key][0];
  picture.src=url;
  document.querySelector('#info').textContent=previews[key][1];
  for (const a of document.querySelectorAll('#full,#zoom')) a.href=url;
});
