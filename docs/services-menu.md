# Встроенные службы OPNsense и навигация GFW

Список собран по узлам Services из [дерева исходников OPNsense Core](https://github.com/opnsense/core/tree/b49622a34f4e9933f7ddcf0a732c792713bb9557/src/opnsense/mvc/app/models/OPNsense). Он описывает встроенные страницы управления без дополнительных пакетов. В [стартовой конфигурации](https://github.com/opnsense/core/blob/master/src/etc/config.xml.sample) включены Unbound и Dnsmasq. Наличие страницы само по себе не означает запуск службы.

| Встроенное меню OPNsense | Возможности GFW |
| --- | --- |
| Captive Portal | Гостевой портал и ваучеры отсутствуют. Личный кабинет GFW предназначен для пользователей VPN |
| DHCRelay | «DHCP Relay» перенаправляет запросы клиентов IPv4 на удалённый сервер |
| Dnsmasq DNS & DHCP | «DNS · GoDNS» и «DHCP · GoDHCP» разделены. Есть локальные зоны, пулы, резервации, аренды и журнал DNS |
| Intrusion Detection | «Suricata · IDS / IPS» объединяет настройки, правила и IOC, события, проверку файла и журнал. Снимки поступают из Security Feed |
| Kea DHCP | GoDHCP выдаёт IPv4. Управления Kea, его DDNS и DHCPv6 нет |
| Monit | «Система → Диагностика → Состояние служб» показывает состояние модулей. Политик автоматического перезапуска Monit нет |
| Network Time | «Служба времени NTP» управляет источниками и доступом клиентов через chronyd |
| Router Advertisements | «IPv6 RA» объявляет внутреннюю сеть /64 для SLAAC через radvd |
| Unbound DNS | «DNS · GoDNS» управляет DNS и локальными зонами GFW. Запросы открываются из «Отчётов». Доменный фид настраивается через Security Feed |

GFW сохраняет собственные разделы Security Feed и FESS. Состав служб конкретного узла зависит от настроек агента. Навигация не включает службы автоматически.

Официальные руководства по [службам](https://docs.opnsense.org/services.html), [DHCP](https://docs.opnsense.org/manual/dhcp.html), [Unbound](https://docs.opnsense.org/manual/unbound.html) и [Suricata](https://docs.opnsense.org/manual/ips.html).
