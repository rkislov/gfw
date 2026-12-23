# Prometheus Exporter для GFW

В «Система → Плагины → Каталог плагинов» найдите **Prometheus Exporter** с пометкой «Системный». Нажмите «Установить». GFW проверит и установит через APT локальный пакет gfw-prometheus из состава шлюза. Для работы нужны systemd и пакетная установка GFW с Linux-агентом. Служба запускается от отдельного пользователя без доступа к ключам панели и сокету агента.

Метрики доступны только на самом шлюзе по адресу `http://127.0.0.1:9797/metrics`. Пример для локального Prometheus или агента сбора на шлюзе

```yaml
scrape_configs:
  - job_name: gfw
    scrape_interval: 15s
    static_configs:
      - targets: ['127.0.0.1:9797']
```

При внешнем сборе используйте локальный агент с пересылкой. На WAN и в административном API новый порт не открывается. Локальные процессы могут читать метрики без токена.

Проверка на шлюзе

```sh
systemctl status gfw-prometheus
curl -fsS http://127.0.0.1:9797/metrics
```

Графики системы и XDP используют снимки с шагом 2 секунды. Пока снимка нет или он старше 15 секунд, сервер возвращает HTTP 503. Проверки служб обновляются каждые 30 секунд. Если они устарели, `gfw_monitor_up` падает до 0 и старые показатели не выдаются. При недоступности Linux-агента проверяйте `gfw_agent_metrics_up`.

| Показатели | Пример PromQL |
| --- | --- |
| Скорость блокировок XDP по фиду и вручную | `sum by (interface, reason) (rate(gfw_xdp_dropped_packets_total[5m]))` |
| Пропущено через XDP | `rate(gfw_xdp_passed_packets_total[5m])` |
| Потери RX из статистики интерфейсов | `rate(gfw_interface_receive_drops_total[5m])` |
| Сохранённые префиксы GeoIP и сбой обновления | `gfw_geoip_prefixes`, `gfw_geoip_update_error` |
| Сколько времени прошло с проверки GeoIP | `time() - gfw_geoip_last_check_timestamp_seconds` |
| Готовность и размер IP, доменных и IOC-списков | `gfw_ioc_repository_up`, `gfw_ioc_repository_entries` |
| Возраст общего снимка Security Feed | `time() - gfw_ioc_feed_last_success_timestamp_seconds` |
| Ошибка проверки внешнего списка объекта | `gfw_address_source_error` |
| Хеши файлов и правила ET в профиле Suricata | `gfw_suricata_file_ioc_hashes`, `gfw_suricata_et_rules` |
| Состояние включённых служб | `(gfw_service_up == 0) and on(service) (gfw_service_enabled == 1)` |
| Очередь и потери коллектора | `gfw_traffic_queue_events`, `rate(gfw_traffic_lost_total[5m])` |
| События conntrack и NFLOG | `rate(gfw_traffic_received_total[5m])` |

Security Feed хранит общий результат загрузки для ips.txt, domains.txt и iocs.json. При сбое статус готовности становится 0, а размеры продолжают отражать последний сохранённый снимок. Метка времени 0 означает отсутствие данных. Счётчики хешей Suricata относятся к настроенному профилю. Состояние службы проверяйте отдельно. Для списков объектов вместо URL выводится короткий идентификатор. Тексты ошибок смотрите в панели.

Чтобы отключить экспорт, в «Установленные плагины» нажмите «Удалить». Удаляется пакет службы. Сбор данных для дашборда и мониторинг GFW продолжаются.
