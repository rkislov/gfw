#!/usr/bin/env python3
"""Read one run-memif.sh log. Exit 0 for a reconciled short run, 1 on
failure or incomplete evidence, 2 if hourly aggregates pass but do not
establish a steady rate. No network or database access.
"""
import argparse
import hashlib
import json
import math
import re
import statistics
import sys
from pathlib import Path

BITS = 1428 * 8  # rate.c counts IPv4 and UDP headers, not Ethernet.


def fields(line):
    pairs = re.findall(r"\b(\w+)=(\S*)", line)
    if len(dict(pairs)) != len(pairs):
        raise ValueError("повтор поля")
    return dict(pairs)


def number(value):
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", value):
        raise ValueError(f"некорректное значение {value!r}")
    return float(value) if "." in value else int(value)


def dispatch_evidence(text, expected=None, require_ring=False):
    """Distinguish a combined worker from two unrelated startup markers."""
    combined = "GFW pair owner=" in text and "GFW TX owner=" in text
    polling = require_ring or "GFW ring-input " in text or "gfw-tx-ring " in text
    ring = polling or "GFW buffer-ring " in text
    if not (combined or expected or ring or "GFW dispatch " in text):
        return None
    single(r"^GFW pair owner=2 helper=1 shards=2$", text)
    mode = single(r"^GFW TX owner=2 sender=1 ports=(wan|both)$", text)
    count, resumed = map(int, single(
        rf"^GFW TX ports={mode} submitted=(\d+) resumed=(\d+) errors=0$", text))
    frames, peak, elapsed, longest = map(int, single(
        rf"^GFW dispatch ports={mode} frames=(\d+) peak=(\d+) enqueue_ns=(\d+) longest_ns=(\d+)$", text))
    if (text.count("GFW dispatch ") != 1 or text.count("GFW TX ") != 2 or (expected and expected != mode)
            or count != resumed or not 0 < frames <= count <= frames*256
            or not 0 < peak <= count or peak*frames < count or not 0 < longest <= elapsed <= frames*longest):
        raise ValueError("не подтверждена передача пакетов потоку совместной проверки")
    if ring:
        if polling:
            single(r"^GFW ring-input worker=1 polling$", text)
            if text.count("GFW ring-input ") != 1 or not re.search(r"^gfw-tx-ring\s+polling\s", text, re.M):
                raise ValueError("нет узла чтения кольца VPP в режиме polling")
        capacity, published, consumed = map(int, single(
            r"^GFW buffer-ring capacity=(\d+) published=(\d+) consumed=(\d+)$", text))
        if (text.count("GFW buffer-ring ") != 1 or not 256 <= capacity <= 1 << 20
                or capacity & (capacity-1) or not published == consumed == count or peak > capacity):
            raise ValueError("не совпали счётчики или размер кольца индексов VPP")
    return mode


def native_tx_counters(text, lan, wan, passed):
    """Match the TX handoff and Linux device counters to the packet journal."""
    modes = re.findall(r"^GFW TX owner=2 sender=1 ports=(wan|both)$", text, re.M)
    if "GFW TX " not in text:
        return
    counts = re.findall(r"^GFW TX ports=(wan|both) submitted=(\d+) resumed=(\d+) errors=0$", text, re.M)
    if len(modes) != 1 or len(counts) != 1 or modes[0] != counts[0][0] or text.count("GFW TX ") != 2:
        raise ValueError("нет согласованных счётчиков передачи между ядрами")
    # The fixture has two return drops (DNS and IPS). Both are counted
    # before TX by VPP, but must never reach the Linux LAN interface.
    tx_lan = lan - 2
    tx_wan = passed - tx_lan
    need = passed if modes[0] == "both" else tx_wan
    if min(tx_lan, tx_wan) < 1 or not int(counts[0][1]) == int(counts[0][2]) == need:
        raise ValueError("не совпали счётчики передачи между ядрами")
    for port, rx, tx in (("lanp", wan, tx_lan), ("wanp", lan, tx_wan)):
        values = re.findall(rf"^Linux veth {port}\n(?:[^\n]*\n){{2}}"
                            r"[ \t]+RX:[^\n]*\n[ \t]+\d+[ \t]+(\d+)([ \t0-9]*)\n"
                            r"[ \t]+TX:[^\n]*\n[ \t]+\d+[ \t]+(\d+)([ \t0-9]*)$", text, re.M)
        if len(values) != 1:
            raise ValueError(f"{port} нет счётчиков Linux")
        received, rx_err, sent, tx_err = values[0]
        if ((int(received), int(sent)) != (rx, tx)
                or rx_err.split() != ["0"]*4 or tx_err.split() != ["0"]*4):
            raise ValueError(f"{port} потери или расхождение с журналом")
    print(f"Между ядрами передано {need} буферов. Выход LAN {tx_lan}, WAN {tx_wan}.")


def kernel_evidence(block, rate):
    rows = re.findall(r"^kernel .*$", block, re.M)
    if len(rows) != 1 or not rows[0].startswith(f"kernel {rate} "):
        raise ValueError(f"{rate} нет замеров ядра для этой ступени")
    data = fields(rows[0])
    groups = []
    for key in ("processed", "dropped", "squeeze"):
        pairs = data[key].split(",")
        if not all(re.fullmatch(r"[0-9]+:[0-9]+", pair) for pair in pairs):
            raise ValueError(f"{rate} некорректный счётчик softnet")
        group = {int(cpu): int(n) for cpu, n in (pair.split(":") for pair in pairs)}
        if len(group) != len(pairs) or (groups and group.keys() != groups[0].keys()):
            raise ValueError(f"{rate} изменился набор CPU")
        groups.append(group)
    if any(re.fullmatch(r"(steal|ticks)\d+", name) for name in data):
        values = {}
        for label in ("steal", "ticks"):
            values[label] = {int(k[len(label):]): int(v) for k,v in data.items()
                             if re.fullmatch(label+r"\d+", k)}
            if values[label].keys() != groups[0].keys():
                raise ValueError(f"{rate} нет статистики времени для всех vCPU")
        ticks, steal = values["ticks"], values["steal"]
        if any(not 0 <= steal[i] <= ticks[i] or ticks[i] == 0 for i in ticks):
            raise ValueError(f"{rate} неверный интервал статистики vCPU")
        peak = max(ticks, key=lambda i: steal[i]/ticks[i])
        print(f"Linux {rate} steal по ВМ {100*sum(steal.values())/sum(ticks.values()):.2f}%, "
              f"максимум на CPU {peak} {100*steal[peak]/ticks[peak]:.2f}%.")
    errors = ("RcvbufErrors", "SndbufErrors", "InErrors", "rx_dropped", "tx_dropped",
              "rx_errors", "tx_errors")
    if sum(groups[1].values()) or any(number(data[name]) for name in errors):
        raise ValueError(f"{rate} во время проверки выросли счётчики потерь или ошибок хоста")
    nic = data.get("iface", "интерфейс ретранслятора")
    if "iface" in data and nic not in ("eth1", "eth2"):
        raise ValueError(f"{rate} неизвестный интерфейс ретранслятора")
    print(f"Linux {rate} без роста потерь softnet и ошибок UDP. Без ошибок на порту ({nic}), "
          f"исчерпаний бюджета softnet по хосту {sum(groups[2].values())}.")
    if any(re.fullmatch(r"(rx|tx)\d+", name) for name in data):
        for direction in ("rx", "tx"):
            queues = {k: int(v) for k, v in data.items() if re.fullmatch(direction+r"\d+", k)}
            if not queues or min(queues.values()) < 0 or not sum(queues.values()):
                raise ValueError(f"{rate} нет статистики очередей {direction}")
            busy = max(queues, key=queues.get)
            print(f"{nic} {rate} {busy} обслужила {queues[busy]} из {sum(queues.values())} пакетов.")
    return data


def external_log(engine, sender, relay, status):
    """Join one external trial without synthesising exit codes or packet counts."""
    tag = single(r"^READY ([0-9a-f]{8})$", relay)
    line = single(r"^(mbps=.*)$", relay)
    kernel = single(r"^(kernel .*)$", relay)
    target = single(r"^(target=.*)$", sender)
    f = fields(line)
    if (f.get("tag") != tag or fields(target).get("tag") != tag
            or engine.splitlines().count(line) != 1
            or not re.fullmatch(r"sender_exit \d+ relay_exit \d+\n?", status)
            or re.search(r"^(?:Trial |sender_exit |mbps=|kernel )", sender, re.M)):
        raise ValueError("не совпали журналы источника, ретранслятора и движка")
    rate = f"{number(f['mbps'])}:{number(f['seconds'])}"
    if not kernel.startswith(f"kernel {rate} "):
        raise ValueError("другая ступень в статистике ядра")
    return f"Trial {rate}\n{sender.rstrip()}\n{line}\n{kernel}\n{status.strip()}\n"


def port_evidence(source, gateway, debian, exits):
    """Validate independent Linux tap observations against the original trial."""
    target = fields(single(r"^(target=.*)$", source))
    tag = target["tag"]
    n = number(target["planned"])
    duration = number(target["seconds"])
    if (not re.fullmatch(r"[a-f0-9]{8}", tag) or target.get("outer_flows") != "4"
            or not isinstance(n, int) or not 1 <= n <= 64 * 65536
            or n != number(target["target"]) * 1000000 * duration // BITS
            or exits.splitlines() != ["eth1_exit 0 eth2_exit 0"]):
        raise ValueError("нет согласованных результатов двух счётчиков LAN")
    for dev, raw in (("eth1", gateway), ("eth2", debian)):
        lines = raw.splitlines()
        start = f"port_ready dev={dev} tag={tag} planned={n}"
        ids = [f"port_ids direction={d} unique={n} missing=0 repeats=0 first_missing=- first_repeat=-1"
               for d in ("query", "reply")]
        if (len(lines) != (6 if dev == "eth1" else 5) or lines[:3] != [start, *ids]
                or lines[-1] != "port_ok"):
            raise ValueError(f"{dev} не подтверждён каждый ID в двух направлениях")
        # A partial final block, even with no kernel drops, is not a pass.
        end = re.fullmatch(
            rf"port_end dev={dev} tag={tag} planned={n} frames=(\d+) joined=(\d+) invalid=0 "
            r"captured=(\d+) filtered=(\d+) dropped=0 seconds=(\d+\.\d+)", lines[-2])
        if not end:
            raise ValueError(f"{dev} нет полного протокола захвата")
        frames, joined, captured, filtered, seconds = map(number, end.groups())
        if (not 0 < frames == captured == filtered or frames + joined != n*2
                or seconds < duration):
            raise ValueError(f"{dev} расходятся счётчики захвата")
        if dev == "eth1":
            timing = re.fullmatch(rf"port_rtt samples={n} reversed=0 p50_us=(\d+) "
                                  r"p99_us=(\d+) max_us=(\d+)", lines[3])
            if not timing:
                raise ValueError("неполная выборка внешнего RTT")
            p50, p99, peak = map(int, timing.groups())
            if not 0 <= p50 <= p99 <= min(100000, peak):
                raise ValueError("неверный внешний RTT")
    def quantile(us):
        return "≥100" if us == 100000 else f"{us/1000:.3f}"
    print(f"LAN {tag} на eth1 и eth2 сверено по {n} запросов и ответов без потерь и повторов. "
          f"RTT на eth1, мс, p50 {quantile(p50)}, p99 {quantile(p99)}, максимум {peak/1000:.3f}.")


def source_evidence(source, stages, require_native=False):
    """Only the external sender can confirm receipt on the original VM."""
    if not source or not stages or "guard=stop" in source:
        raise ValueError("нет полного протокола внешнего генератора")
    trials = re.split(r"^Trial ", source, flags=re.M)
    if len(trials) != len(stages)+1 or trials[0].strip():
        raise ValueError("не совпали этапы внешнего генератора")
    for (tag, p), block in zip(stages.items(), trials[1:]):
        rate = f"{p['mbps']}:{p['seconds']}"
        targets = re.findall(r"^target=.*$", block, re.M)
        if (not block.startswith(rate+"\n") or len(targets) != 1
                or re.findall(r"^sender_exit.*$", block, re.M) != ["sender_exit 0 relay_exit 0"]
                or re.findall(r"^(guard=ok|target=\d+) ", block, re.M)
                    != ["guard=ok", f"target={p['mbps']}", "guard=ok"]):
            raise ValueError(f"{rate} нет подтверждения запуска и завершения на двух ВМ")
        raw = fields(targets[0])
        if raw.pop("tag", None) != tag:
            raise ValueError(f"{rate} другая метка внешней серии")
        f = {k: number(v) for k, v in raw.items()}
        planned = p["planned"]
        if "outer_flows" in f or "outer_flows" in p:
            if f.get("outer_flows") not in (1, 4) or p.get("outer_flows") != f["outer_flows"]:
                raise ValueError(f"{rate} не совпало число внешних потоков UDP")
            print(f"{rate} внешних потоков UDP {f['outer_flows']}.")
        if "source_udp " in block or "iface=eth2" in block:
            sockets, capacity, drops = map(int, single(
                r"^source_udp sockets=(\d+) rcvbuf_total=(\d+) drops=(\d+)$", block))
            if drops or sockets != f.get("outer_flows") or not 0 < capacity <= sockets * (8 << 20):
                raise ValueError(f"{rate} потери или неверные параметры приёмных сокетов")
            print(f"Внешняя ВМ {rate} UDP-сокетов {sockets}, суммарный буфер {capacity} байт, сбросов {drops}.")
        if (f["target"] != p["mbps"] or f["seconds"] != p["seconds"]
                or not f["planned"] == f["sent"] == f["received"] == p["relay_tx"] == planned
                or any(f[k] for k in ("missing", "dup", "invalid", "extra", "stopped"))
                or not 0 <= f["live_replies"] <= planned or not 0 < f["send_ms"] <= f["total_ms"]):
            raise ValueError(f"{rate} внешняя доставка не подтверждена")
        if require_native or "source_native" in block or "receiver_native" in block:
            tx, calls, cpu = map(int, single(
                r"^source_native datagrams=(\d+) tx_calls=(\d+) tx_cpu_us=(\d+)$", block))
            rx, batches, time_us = map(int, single(
                r"^receiver_native datagrams=(\d+) rx_calls=(\d+) rx_cpu_us=(\d+)$", block))
            if ("source_gso" in block or f.get("outer_flows") != 4
                    or (p["mbps"], p["seconds"]) not in ((100, 5), (500, 2), (1000, 5), (1000, 30))
                    or not tx == rx == planned or not calls <= tx <= 8*calls or not batches <= rx <= 16*batches
                    or not 0 < cpu <= f["send_ms"]*1000 + 10000
                    or not 0 < time_us <= f["total_ms"]*1000 + 1100000
                    or f["send_ms"] > p["seconds"]*1000 + 10):
                raise ValueError(f"{rate} не подтверждён пакетный режим внешнего генератора")
            print(f"{rate} sendmmsg {calls}, recvmmsg {batches}, время CPU {cpu/1e6:.3f} и {time_us/1e6:.3f} с.")
        if "source_gso " in block:
            mode, datagrams, calls, cpu, extra = single(
                r"^source_gso group=([48]|auto) datagrams=(\d+) calls=(\d+) cpu_us=(\d+)(?: merged=(\d+))?$", block)
            datagrams, calls, cpu = map(int, (datagrams, calls, cpu))
            group, merged = (4, int(extra or "0")) if mode == "auto" else (int(mode), 0)
            if ((mode == "auto") != bool(extra) or merged > planned//8
                    or datagrams != planned or calls+merged != (planned+group-1)//group or f["outer_flows"] != 4
                    or rate not in ("1000:5", "1000:30") or not 0 < cpu <= f["send_ms"]*1000+1000):
                raise ValueError(f"{rate} неверный объём групповой отправки")
            print(f"Генератор {rate} UDP GSO, {datagrams} дейтаграмм, {calls} успешных вызовов, "
                  f"CPU процесса отправки {cpu/1e6:.3f} с.")
        for k, count, duration in (("tx_mbps", planned, "send_ms"),
                                   ("live_mbps", f["live_replies"], "send_ms"),
                                   ("rx_mbps", planned, "total_ms")):
            if abs(f[k]*f[duration] - count*BITS/1000) > .00051*(f[duration]+f[k]):
                raise ValueError(f"{rate} внешняя скорость не согласуется со счётчиками")
        received, elapsed = 0, 0
        windows = re.findall(r"^rx_window=.*$", block, re.M)
        for i, row in enumerate(windows):
            w = {k: number(v) for k, v in fields(row).items()}
            width = w["window_ms"]
            if (w["rx_window"] != i+1 or w["from_ms"] != elapsed or not 0 < width <= 5000
                    or (i+1 < len(windows) and width != 5000)
                    or abs(width*w["window_mbps"] - w["unique"]*BITS/1000) > .00051*(width+w["window_mbps"])):
                raise ValueError(f"{rate} неверный интервал приёма на внешней ВМ")
            received += w["unique"]
            elapsed += width
        if received != planned or abs(elapsed-f["total_ms"]) > .001:
            raise ValueError(f"{rate} неполная серия интервалов внешней ВМ")
        if "udp_gso" in p:
            kernel = kernel_evidence(block, rate)
            segments, batches = p["gso_segments"], p["gso_batches"]
            if (p["udp_gso"] not in (0, 1) or not 2*batches <= segments <= min(planned, 16*batches)
                    or (not p["udp_gso"] and segments)):
                raise ValueError(f"{rate} неверные счётчики UDP GSO")
            if p["udp_gso"]:
                print(f"UDP GSO {rate} сгруппировано {segments} из {planned} ответов в {batches} отправок.")
        if "relay_timeout_ms" in p or "source_qdisc " in block or "qdisc_drops=" in block:
            rows = re.findall(r"^source_qdisc .*$", block, re.M)
            if len(rows) != 1 or "udp_gso" not in p or "relay_timeout_ms" not in p:
                raise ValueError(f"{rate} нет подтверждения qdisc на обеих ВМ")
            sender = fields(rows[0])
            for name, stats, prefix in (("генератор", sender, ""),
                                        ("ретранслятор", kernel, "qdisc_")):
                drops, requeues, packets = (int(stats.get(prefix+k, "-1"))
                                             for k in ("drops", "requeues", "packets"))
                if drops or requeues < 0 or packets <= 0:
                    raise ValueError(f"{rate} потери или неверные счётчики qdisc, {name}")
                print(f"Linux {rate} qdisc, {name}. Пакетов {packets}, "
                      f"повторно поставлено в очередь {requeues}, сбросов {drops}.")
            counters = ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes")
            if any(k in sender or k in kernel for k in counters):
                for stats in (sender, kernel):
                    if any(int(stats.get(k, "-1")) <= 0 for k in counters):
                        raise ValueError(f"{rate} нет полных замеров интерфейсов")
                print(f"Интерфейсы {rate} за период наблюдения, включая служебный трафик. "
                      f"Туда {sender['tx_packets']} → {kernel['rx_packets']}, "
                      f"обратно {kernel['tx_packets']} → {sender['rx_packets']}.")
            slow, longest = p["relay_slow_batches"], p["relay_max_us"]
            if (p["relay_timeout_ms"] != 100 or not 0 <= slow <= planned or longest < 0
                    or (longest >= 1000) != bool(slow)):
                raise ValueError(f"{rate} неверный замер времени отправки")
            print(f"{rate} отправок длительностью от 1 мс было {slow}, максимум {longest/1000:.3f} мс.")
        print(f"Внешняя ВМ {rate} отправила и получила {planned}, подача {f['tx_mbps']}, "
              f"ответы в окне {f['live_mbps']}, с ожиданием {f['rx_mbps']} Мбит/с.")


def mixed_wal_evidence(text, trials, total, buffers):
    """Separate the producer ring (head-tail) from unconfirmed work
    (head-acked), including data already handed to the WAL uploaders.
    """
    external = "Placement external=" in text
    checkpoints = re.findall(r"^GFW WAL checkpoint=.*$", text, re.M)
    if checkpoints != (["GFW WAL checkpoint=relay-finished"] if external else []):
        raise ValueError("не подтверждён момент замера WAL")
    moment = "после проверки доставки ретранслятором" if external else "сразу после нагрузки"
    lines = re.findall(r"^GFW WAL async acked .*", text, re.M)
    if len(lines) != len(trials)+2 or not trials or not buffers:
        raise ValueError("нет всех снимков WAL до, после нагрузки и после выгрузки")
    observed = []
    for line in lines:
        match = re.fullmatch(r"GFW WAL async acked (\d+) pending (\d+) lost 0 uncertain 0 errors 0 "
                             r"peak \d+ capacity (\d+) high-water (\d+)", line)
        if not match:
            raise ValueError("неверный снимок WAL")
        ack, pending, capacity, high = map(int, match.groups())
        if not 0 <= high <= capacity or not capacity or (observed and (
                ack < observed[-1][0] or capacity != observed[-1][2] or high < observed[-1][3])):
            raise ValueError("сброс счётчиков или изменение размера кольца")
        observed.append((ack, pending, capacity, high))
    if (observed[0][:2] != (0, 0) or observed[0][3] or observed[-1][:2] != (total, 0)
            or observed[-1][3] != max(int(worker[4]) for worker in buffers)):
        raise ValueError("не совпали границы испытаний WAL и счётчики потоков")
    expected = total - 2*sum(count for _, count in trials)
    for (stage, count), (ack, pending, capacity, high) in zip(trials, observed[1:-1]):
        expected += 2*count
        if ack+pending != expected:
            raise ValueError("не совпало число поступивших записей на границе нагрузки " + stage)
        print(f"{stage} {moment} ожидали подтверждения {pending} из {expected} записей. "
              f"Пик заполнения кольца к этому моменту {high} из {capacity}.")
    print(f"После выгрузки подтверждено {total}, остаток 0.")


def audit_window(samples, controls=0, total=None):
    """Longest continuous interval with new VPP rows on every poll.

    Compare cumulative counters on the same collector clock. Exclude
    idle repeats and final catch-up from the estimated confirmation rate.
    """
    start = prev = longest = None
    for row in samples:
        cur = row["audit"]
        if not cur or cur.get("drained") or "rows" not in cur or cur["rows"] < controls:
            start = prev = None
            continue
        if not 0 <= cur["confirmed"] <= cur["rows"]:
            raise ValueError("неверные счётчики подтверждения аудита")
        # A poll at either boundary can include the quiet period before
        # the first packet or the drain after the last packet. In a real
        # run we know both boundaries from the exact final reconciliation.
        if total is not None:
            if cur["rows"] > total:
                raise ValueError("счётчик аудита превышает итоговое число строк")
            if cur["rows"] in (controls, total):
                start = prev = None
                continue
        if prev:
            ms = cur["elapsed_ms"]-prev["elapsed_ms"]
            if ms < 0 or cur["rows"] < prev["rows"] or cur["confirmed"] < prev["confirmed"]:
                raise ValueError("сброс счётчиков аудита")
            # The sampler and collector have independent clocks. Seeing
            # the same snapshot twice is not a new idle collector poll.
            if ms == 0:
                if cur["rows"] != prev["rows"] or cur["confirmed"] != prev["confirmed"]:
                    raise ValueError("разные счётчики за один момент времени")
                continue
            if cur["rows"] == prev["rows"] or ms > 3000:
                start = cur
            elapsed = cur["elapsed_ms"]-start["elapsed_ms"]
            if elapsed >= 5000 and (not longest or elapsed > longest[0]):
                longest = elapsed, start, cur
        else:
            start = cur
        prev = cur
    return longest


def active_samples(samples, controls, total):
    """Use only intervals bounded by two distinct in-flight samples.
    Do not filter by ACK rate. A stalled WAL is part of the measurement.
    """
    for before, after in zip(samples, samples[1:]):
        a, b = before.get("audit"), after.get("audit")
        if not (a and b and "rows" in a and "rows" in b and
                controls < a["rows"] < b["rows"] < total and
                0 < b["elapsed_ms"]-a["elapsed_ms"] <= 3000):
            continue
        if after.get("vpp") and after["vpp"].get("cpu_pct") is not None:
            span = after["monotonic_s"]-before["monotonic_s"]
            if 0 < span <= 3:
                yield span, after


def audit_interval(samples, controls=0, total=None):
    window = audit_window(samples, controls, total)
    if window:
        elapsed, start, end = window
        return elapsed, end["rows"]-start["rows"], end["confirmed"]-start["confirmed"]


def queue_delta(first, last):
    # In-flight rows already belong to the durable backlog.
    for row in (first, last):
        if (min(row["ram"], row["wal"]) < 0 or row["ram"]+row["wal"] != row["rows"]-row["confirmed"]):
            raise ValueError("изменение очереди расходится со счётчиками")
    return last["ram"]-first["ram"], last["wal"]-first["wal"]


def device_interval(a, b, field="wal_device"):
    """Use complete Linux block statistic intervals only, never infer missing I/O."""
    first, last = a.get(field), b.get(field)
    seconds = b["monotonic_s"] - a["monotonic_s"]
    if not first or not last or not 0 < seconds <= 3:
        return None
    diff = {}
    for key in ("writes", "sectors", "write_ms", "weighted_ms"):
        if (type(first.get(key)) is not int or type(last.get(key)) is not int
                or not 0 <= first[key] <= last[key]):
            return None
        diff[key] = last[key] - first[key]
    return (diff["sectors"] / (2048*seconds), diff["weighted_ms"] / (1000*seconds),
            diff["write_ms"] / diff["writes"] if diff["writes"] else None)


def device_pressure(samples, controls, total):
    rows = []
    for a, b in zip(samples, samples[1:]):
        left, right = a.get("audit") or {}, b.get("audit") or {}
        if not controls < left.get("rows", 0) < right.get("rows", 0) < total:
            continue
        data = device_interval(a, b)
        if data:
            rows.append((*data, right["ram"] + right["wal"]))
    if not rows:
        return
    speed, depth, delay, pending = max(rows, key=lambda x: x[1])
    median = statistics.median(row[1] for row in rows)
    wait = f"{delay:.2f} мс" if delay is not None else "нет данных"
    print(f"Раздел WAL, все процессы, интервалов {len(rows)}. Медиана глубины очереди I/O {median:.2f}. "
          f"При пике {depth:.2f} запись {speed:.2f} МиБ/с, среднее время записи {wait}. "
          f"Ближайшая выборка аудита на конец интервала содержит {pending} неподтверждённых строк.")


def load_intervals(samples, controls, total):
    for span, row in active_samples(samples, controls, total):
        yield span, row["vpp"]["cpu_pct"], row["audit"]["rows"]-row["audit"]["confirmed"]


def worker_load(samples, controls, total):
    """Measure both workers over the same busy intervals, excluding startup and drain."""
    tids = None
    usage = [0., 0.]
    duration = 0.
    for span, row in active_samples(samples, controls, total):
        pair = [row.get("vpp_workers", {}).get(f"vpp_wk_{i}") for i in range(2)]
        if not all(pair):
            raise ValueError("нет синхронных измерений обоих потоков VPP")
        current = [p["tid"] for p in pair]
        if len(set(current)) != 2 or min(current) <= 0 or (tids and current != tids):
            raise ValueError("изменились идентификаторы потоков VPP")
        tids = current
        duration += span
        for i, p in enumerate(pair):
            elapsed, used = p["interval_ms"], p["cpu_ms"]
            if not (0 < elapsed and abs(elapsed - 1000*span) <= 10 and 0 <= used <= elapsed+10):
                raise ValueError("неверный интервал нагрузки VPP")
            usage[i] += used
    if not duration:
        return None
    return duration, *(cpu/(10*duration) for cpu in usage)


def telemetry(text, trials, returned, confirmed, native=False, remote=False):
    """RTT covers the isolated path. Never infer external TX from an ACK."""
    timing = re.findall(r"^RTT relay_dns .*$" if remote else r"^RTT local_dns .*$", text, re.M)
    if len(timing) != len(trials):
        raise ValueError("нет измерений RTT по каждому этапу")
    for (stage, count), line in zip(trials, timing):
        f = fields(line)
        if (f["rate"] != stage or number(f["measured"]) != count or number(f["missed"]) != 0):
            raise ValueError(f"{stage} неполная выборка RTT")
        keys = ["p50", "p95", "p99"]
        if "p999_us" in f:
            keys.append("p999")
        keys.append("max")
        latency = [number(f[k+"_us"])/1000 for k in keys]
        if latency != sorted(latency):
            raise ValueError(f"{stage} нарушен порядок квантилей RTT")
        scope = "от ретранслятора " if remote else ""
        print(f"{stage} RTT {scope}в мс " + " ".join(
            f"{'p99.9' if k=='p999' else k}={v:.3f}" for k, v in zip(keys, latency)))
    state = re.findall(r"^GFW IPS return (wan|lan) seen (\d+) invalid 0$", text, re.M)
    if not native and ([s for s, _ in state] != ["wan", "lan"] or sum(int(n) for _, n in state) != returned):
        raise ValueError("не совпали счётчики возврата из IPS")
    samples = [json.loads(row) for row in re.findall(r"^GFW load (.*)$", text, re.M)]
    if len(samples) < 2:
        raise ValueError("нет секундных измерений")
    prev, last, peak, peak_total = None, None, 0, 0
    usage = {k: [] for k in ("vpp", "collector")}
    if not native:
        usage["ips"] = []
    for row in samples:
        if native and (row.get("credits") is not None or row.get("ips") is not None):
            raise ValueError("смешаны измерения разных движков")
        stamp = row["monotonic_s"]
        if prev is not None and not 0 < stamp-prev <= 3:
            raise ValueError("разрыв измерений более трёх секунд или неверное время")
        prev = stamp
        a = row["audit"]
        if a:
            if a["stale"] or any(a.get(k, 0) for k in ("lost", "failures", "vpp_errors")):
                raise ValueError("остановка опроса или ошибки коллектора")
            peak = max(peak, a["wal"])
            peak_total = max(peak_total, a["wal"] + a.get("ram", 0))
            last = a
        for name, stats in usage.items():
            proc = row[name]
            if proc and proc["cpu_pct"] is not None:
                stats.append((proc["cpu_pct"], proc["rss_kib"]))
    if not last or not last["drained"] or last["confirmed"] != confirmed:
        raise ValueError("отсутствует финальное подтверждение очереди")
    if native:
        # Native ACL, deny and HTTP controls all run before the DNS load.
        controls = confirmed-2*sum(count for _, count in trials)
        device_pressure(samples, controls, confirmed)
        window = audit_window(samples, controls, confirmed)
        if window:
            elapsed, start, end = window
            arrived, acked = end["rows"]-start["rows"], end["confirmed"]-start["confirmed"]
            print(f"Аудит за {elapsed/1000:.2f} с непрерывного поступления по выборке. "
                  f"VPP {arrived*1000/elapsed:.0f} строк/с, подтверждено {acked*1000/elapsed:.0f} строк/с, "
                  f"изменение очереди {arrived-acked:+d} строк.")
            if "ram" in start and "ram" in end:
                ram, wal = queue_delta(start, end)
                print(f"Изменение в RAM {ram:+d}, в WAL до подтверждения {wal:+d}. "
                      "Разница двух замеров зависит от границ блоков.")
        active = list(load_intervals(samples, controls, confirmed))
        if len(active) >= 9:
            duration = sum(s for s, _, _ in active)
            cores = sum(s*p for s, p, _ in active)/(100*duration)
            queue = [count for _, _, count in active]
            third = len(active)//3
            early, late = statistics.median(queue[:third]), statistics.median(queue[-third:])
            print(f"За {duration:.2f} с измеренной нагрузки VPP занимал в среднем {cores:.3f} ядра. "
                  f"Медиана неподтверждённых записей в первой трети {early:g}, в последней {late:g}.")
        if "GFW pair owner=" in text and ("GFW dispatch " in text or any(r.get("vpp_workers") for r in samples)):
            workers = worker_load(samples, controls, confirmed)
            if workers:
                duration, helper, owner = workers
                print(f"Под нагрузкой за {duration:.2f} с CPU помощника {helper:.2f}%, владельца {owner:.2f}%.")
            if "GFW dispatch " in text and trials[0][0].endswith(":30") and (not workers or workers[0] < 25):
                raise ValueError("недостаточно измерений обоих потоков VPP под нагрузкой")
    for side, seen in state:
        port = samples[-1]["credits"][side]
        if port["blocked"] != 1 or port["rx"] != int(seen)+1:
            raise ValueError(f"{side} не совпали счётчики memif и IPS")
    for worker in ("vpp_wk_0", "vpp_wk_1", "gfw-wal", "gfw-wal-pair", "gfw-insert-0", "gfw-insert-1"):
        intervals = [r["vpp_workers"][worker] for r in samples if r.get("vpp_workers", {}).get(worker)]
        if intervals:
            elapsed = sum(t["interval_ms"] for t in intervals)
            if elapsed <= 0 or any(min(t["cpu_ms"], t["wait_ms"]) < 0 for t in intervals):
                raise ValueError(f"{worker} некорректное время планировщика")
            cpu = sum(t["cpu_ms"] for t in intervals) * 100 / elapsed
            wait = sum(t["wait_ms"] for t in intervals) * 100 / elapsed
            peak_wait = max(t["wait_ms"] for t in intervals)
            print(f"{worker} за {len(intervals)} интервалов CPU {cpu:.1f}%, ожидание запуска {wait:.1f}%, "
                  f"максимум за интервал {peak_wait:.2f} мс")
    print(f"Замеров {len(samples)}, пик WAL по выборке {peak} строк. CPU в процентах одного ядра.")
    if native:
        print(f"Пик неподтверждённых записей в RAM и WAL по выборке {peak_total}.")
    for name, stats in usage.items():
        if not stats:
            raise ValueError("нет измерений процесса " + name)
        if name == "collector" and "GFW WAL backend=VPP " in text:
            name = "Проверка ClickHouse"
        print(f"{name} средний CPU {sum(p for p,_ in stats)/len(stats):.1f}% "
              f"пик RSS {max(r for _,r in stats)/1024:.1f} МиБ")


def windows(text, stages, required):
    """Report the cumulative in-flight count on each exact second boundary.

    The sender samples before a successful syscall, the receiver after it.
    The live counter has a different cut-off (sender completion).
    """
    lines = re.findall(r"^window\b.*$", text, re.M)
    if not lines and not required:
        return
    if not stages or len(lines) != sum(p["seconds"] for p in stages.values()):
        raise ValueError("нет полного набора секундных измерений генератора")
    rows = iter(lines)
    for tag, p in stages.items():
        prev = (0, 0, 0, 0)
        peak = 0
        speeds = []
        queries = []
        for second in range(1, p["seconds"]+1):
            m = re.fullmatch(r"window tag=([0-9a-f]{8}) sec=([0-9]+) q_tx=([0-9]+) "
                             r"q_rx=([0-9]+) r_tx=([0-9]+) r_rx=([0-9]+)", next(rows))
            if not m or m[1] != tag or int(m[2]) != second:
                raise ValueError(f"{tag} нарушена последовательность секундных измерений")
            counts = tuple(map(int, m.groups()[2:]))
            # Integer remainder pacing cannot send earlier than slot k.
            # A relay can receive a burst due to scheduling on either VM.
            # Its first receive is later than the source's pacer origin.
            ceiling = p["planned"] if "relay_tx" in p else (second*p["mbps"]*1000000+BITS-1)//BITS
            if (counts[0] > ceiling or not p["planned"] >= counts[0] >= counts[1] >= counts[2] >= counts[3]
                    or any(x < y for x, y in zip(counts, prev))):
                raise ValueError(f"{tag} нарушен порядок счётчиков на секунде {second}")
            peak = max(peak, counts[0] - counts[3])
            queries.append((counts[1]-prev[1])*BITS/1e6)
            speeds.append((counts[3]-prev[3])*BITS/1e6)
            prev = counts
        # send_ms is rounded to .01 ms. If the sender finished strictly
        # inside the window, all successful sends must be present.
        if p["send_ms"] < p["seconds"]*1000 - .005 and prev[0] != p["q_tx"]:
            raise ValueError(f"{tag} неполная отправка на последней границе")
        if not prev[0]:
            raise ValueError(f"{tag} нет отправки в окне")
        print(f"{tag} на границах секунд максимум без ответа {peak}, "
              f"к концу {prev[0]-prev[3]}, не отправлено к границе {p['planned']-prev[0]}, "
              f"минимум за секунду {min(queries):.3f} Мбит/с запросов и {min(speeds):.3f} Мбит/с ответов")


def single(pattern, data):
    found = re.findall(pattern, data, re.M)
    if len(found) != 1:
        raise ValueError("нет единственного подтверждения " + pattern.split("(")[0])
    return found[0]


def decision_evidence(text, total):
    for marker in ("GFW L7 switch ", "direct decisions "):
        if text.count(marker) != 1:
            raise ValueError("нет единственного подтверждения смены ревизии и решений VPP")
    boundary = int(single(r"^GFW L7 switch boundary=(\d+)$", text))
    rows, old, new = map(int, single(
        r"\bdirect decisions v1 rows=(\d+) rev217=(\d+) rev218=(\d+) mismatches=0$", text))
    if not (5 <= boundary == old < rows == total and old + new == rows):
        raise ValueError("не совпали ревизии L7 в VPP и ClickHouse")
    return old, new


def l7_evidence(text):
    rows = re.findall(r"^L7 serial=.*$", text, re.M)
    expected = []
    for serial, (rule, action) in enumerate((
            ("dns-wan", 2), ("dns-lan", 1), ("dns-deny-wan", 3),
            ("dns-wan", 2), ("dns-deny-lan", 3)), 1):
        label = f"DNS/{action}/1/DNS {rule[-3:]}"
        expected.append(f"L7 serial={serial} rule={rule} native={label} ndpi={label} match=1")
    if rows != expected or "L7 missing" in text or "L7 negative control" in text:
        raise ValueError("расхождение контрольных пакетов L7 и nDPI")
    if re.findall(r"^L7 rejected=.*$", text, re.M) != [
            "L7 rejected=missing,extra,duplicate,order,side,rule,action,ordinal,app,reason,address,port"]:
        raise ValueError("неполная отрицательная проверка L7")
    if re.findall(r"\bdirect L7 .*", text) != [
            "direct L7 receipts serials=1..5 ioc=3 dns_deny=2",
            "direct L7 rate flows=64 matched=128"]:
        raise ValueError("отсутствуют или повторяются подтверждения L7 из ClickHouse")


def mixed_profiles(text):
    return any(s in text for s in ("GFW L7 priority=", "GFW L7 service selectors=",
                                    "host shadow receipts revision=216", "test=profiles status=ok sessions=40"))


def cached_profiles(text):
    return any(s in text for s in ("GFW L7 cache ", "cache receipts frames=", "Linux replay order=",
                                   "host shadow receipts revision=217"))


def default_profiles(text):
    return any(s in text for s in ("default receipts ", "test=profiles status=ok sessions=48",
                                   "flows=48 matched=32", "syn=48 closed=48"))


def cache_evidence(text, frames, original, priority, defaults):
    for marker in ("GFW L7 cache ", "Linux replay order=", "cache receipts frames=", "host shadow receipts revision="):
        if text.count(marker) != 1:
            raise ValueError("нет единственного подтверждения " + marker)
    replacement = single(r"^GFW L7 cache old=217 rejected=1 new=218 sha256=([0-9a-f]{64})$", text)
    replay, moved = map(int, single(r"Linux replay order=wal frames=(\d+) moved=(\d+)$", text))
    flows, first = (48, 48) if defaults else (40, 31)
    counts = single(rf"cache receipts frames=(\d+) syn={flows} closed={flows} first={first} wait=(\d+) "
                    r"no_group=(\d+) expired=(\d+) hits_out=(\d+) hits_in=(\d+) "
                    r"payload_out=(\d+) payload_in=(\d+) differences=0$", text)
    total, wait, negative, expired, out, incoming, data_out, data_in = map(int, counts)
    if not (original != replacement and replay == frames == total and moved <= frames and moved != 1
            and total == first + wait + negative + expired + out + incoming
            and wait >= 3*flows and (negative == 0 if defaults else negative >= 9) and expired >= 2
            and out >= data_out >= (46 if defaults else 30) and incoming >= data_in >= (47 if defaults else 31)):
        raise ValueError("расхождение кэша L7, смены политики или последовательности журнала")
    if defaults:
        rows = single(r"default receipts frames=(\d+) http=3 tls=6 unknown=4 budget=3 drop=(\d+) log=(\d+) "
                      r"hits_out=(\d+) hits_in=(\d+) retired_drop=(\d+) ech=2 differences=0$", text)
        cnt, drops, logs, d_out, d_in, retired = map(int, rows)
        if not (text.count("default receipts ") == 1 and cnt == frames and retired == expired
                and drops == (6 if priority == "services" else 1) and logs == 16-drops
                and 15 <= d_out <= out-31 and 15 <= d_in <= incoming-32):
            raise ValueError("не совпали действия по умолчанию или отозванные привязки")
        print(f"Без группы. Блокировок {drops}, записей без блокировки {logs}, "
              f"отброшено по устаревшей метке {retired}. Теневые решения.")
    print(f"Кэш L7. Всего кадров {total}, повторных решений по исходящим {out}, по входящим {incoming}. "
          f"Кадров с устаревшей политикой {expired}. Изменили позицию при сверке по журналу {moved}.")


def host_profile_evidence(text, order=None, require_cache=False, require_defaults=False):
    original = single(r"^GFW L7 host shadow ([0-9a-f]{64})$", text)
    defaults = require_defaults or default_profiles(text)
    cache = defaults or require_cache or cached_profiles(text)
    if cache or order or mixed_profiles(text):
        single(r"^GFW L7 service selectors=21 unmapped=3$", text)
        priority = single(r"^GFW L7 priority=(services|categories)$", text)
        flows, matched, misses, deferred = (48, 32, 16, 0) if defaults else (40, 31, 8, 1)
        frames = int(single(rf"^test=profiles status=ok sessions={flows} source=ok frames=(\d+) capture_loss=0$", text))
        reference = int(single(rf"Linux nDPI host reference frames=(\d+) flows={flows} matched={matched}$", text))
        revision = 217 if cache else 216
        receipts, actual = single(rf"host shadow receipts revision={revision} frames=(\d+) flows={flows} "
                                  rf"http=15 tls={matched-15} negative={misses} deferred={deferred} "
                                  r"differences=0 order=(services|categories)$", text)
        if priority != actual or (order and priority != order) or not 240 <= frames == reference == int(receipts) <= 2048:
            raise ValueError("расхождение смешанных групп L7, порядка или журнала")
        if cache:
            cache_evidence(text, frames, original, priority, defaults)
        print(f"Группы L7 ({priority}). Проверено кадров {frames}, совпадений {matched}, "
              f"без совпадений {misses}, отложено {deferred}. Три селектора без детектора.")
        return frames
    frames = int(single(r"^test=profiles status=ok sessions=16 source=ok frames=(\d+) capture_loss=0$", text))
    reference = int(single(r"Linux nDPI host reference frames=(\d+) flows=16 matched=10$", text))
    receipts = int(single(r"host shadow receipts revision=215 frames=(\d+) flows=16 http=5 tls=5 "
                          r"negative=6 differences=0$", text))
    if not 16*6 <= frames == reference == receipts <= 2048:
        raise ValueError("не совпали захват, nDPI и журнал для доменных групп")
    print(f"Теневые доменные группы L7. Проверено {frames} кадров, 5 пар HTTP и TLS, "
          "6 отрицательных сценариев.")
    return frames


def tls_evidence(text, catalogs, profiles=False):
    names, ech, other = (11, 2, 12) if profiles else (4, 1, 4)
    counts = "matched=2 alerts=3 multiple=1"
    if profiles and mixed_profiles(text):
        names, other = 23, 24
        counts = "matched=4 alerts=6 multiple=2"
    missing = 1
    if profiles and default_profiles(text):
        names, ech, missing, other = 25, 3, 2, 28
    total, excluded = map(int, single(
        rf"^GFW TLS indexed=(\d+) unsupported=(\d+) names={names} {counts} "
        rf"omitted=0 tcp_errors=0 incomplete=0 invalid=0 limited=0 ech={ech} no_name={missing} other={other}$", text))
    inv = catalogs[1]
    if not (inv["active"] == catalogs[0]["active"] == total+excluded and inv["indexed"] == total
            and inv["unsupported"] == excluded and 2 < total <= inv["tls"] <= inv["active"]):
        raise ValueError("расхождение состава индекса TLS")
    frames = int(single(r"^test=tls status=ok sessions=6 (?:nat|source)=ok frames=(\d+) capture_loss=0$", text))
    rows = int(single(r"TLS receipts pcap=[0-9a-f]{64} frames=(\d+) flows=6 matches=2 missing=0 unexpected=0$", text))
    if not 1 <= frames == rows <= 2048:
        raise ValueError("не совпали захват TLS и строки ClickHouse")
    print(f"Теневой индекс TLS {total}, вне индекса {excluded}. Проверено 6 соединений и {frames} кадров.")
    return frames


def feed_evidence(text, comparison=None, zip_sha=None, reference=None):
    """Tie both VPP loads to the same pinned snapshot and ordered local rules."""
    sha = r"[0-9a-f]{64}"
    digest = f"({sha})"

    def record(data, label, pattern):
        lines = [row for row in data.splitlines() if row.startswith(label)]
        match = re.fullmatch(pattern, lines[0]) if len(lines) == 1 else None
        if not match:
            raise ValueError(f"нет однозначного подтверждения {label}")
        return match.groups()

    def images(data):
        result = []
        for label in ("GFW Feed image ", "GFW loaded image "):
            if sum(row.startswith(label) for row in data.splitlines()) != 4:
                raise ValueError("нужны четыре контрольные суммы Feed и VPP")
            result.append(tuple(record(data, label+k+" ", label+k+" "+digest)[0]
                                for k in ("dns", "tls", "host", "uri")))
        if result[0] != result[1] or len(set(result[0])) != 4:
            raise ValueError("загружены другие индексы VPP")
        return result[0]

    def inventory(data):
        rows = [json.loads(row) for row in data.splitlines() if row.startswith('{"active":')]
        if len(rows) != 4 or len({r["active"] for r in rows}) != 1:
            raise ValueError("разные составы правил Feed")
        return rows

    labels = ("GFW Feed ", "GFW loaded image ")
    if not any(row.startswith(labels) for row in text.splitlines()):
        if comparison is not None or zip_sha is not None:
            raise ValueError("нет результатов проверки Feed")
        return False

    def baseline(data):
        if "GFW Feed zip=" in data:
            raise ValueError("ожидается независимая локальная сборка")
        return record(data, "GFW Feed comparison ", f"GFW Feed comparison base={digest} local={digest}")

    loaded = images(text)
    catalogs = inventory(text)
    if reference is not None:
        source, controls, loaded_rules = record(
            reference, "Full ET ", rf"Full ET base={digest} local={digest} loaded=(\d+) file_ioc=1 failed=0 skipped=0")
        if (int(loaded_rules) != catalogs[0]["active"]+1 or
                (source, controls) != single(rf"^GFW Feed (?:comparison|zip={sha}) base={digest} local={digest}(?: |$)", text)):
            raise ValueError("полный набор правил эталона не совпал с политикой GFW")
        print(f"Эталон для HTTP загрузил {loaded_rules} правил без пропусков.")
    if comparison is None and zip_sha is None:
        baseline(text)
        print("Проверены четыре локальных индекса VPP.")
        return True
    if not comparison or not zip_sha or "GFW Feed comparison " in text:
        raise ValueError("для сверки Feed нужны ZIP и журнал локальной сборки")
    archive, base, local, active, added, indexed = record(
        text, "GFW Feed zip=", rf"GFW Feed zip={digest} base={digest} local={digest} active=(\d+) added=(\d+) indexed=(\d+)")
    n = int(active)+int(added)
    actual = sum(c["indexed"] for c in catalogs[:3])+catalogs[3]["uris"]
    if not (zip_sha == archive and baseline(comparison) == (base, local)
            and images(comparison) == loaded and inventory(comparison) == catalogs
            and int(active) > 0 and int(added) == 8 and n == catalogs[0]["active"]
            and 8 <= int(indexed) == actual <= n):
        raise ValueError("Feed и локальная сборка VPP не совпали")
    print(f"Feed и локальная сборка совпали по 4 индексам. Покрыто {actual} из {n} правил.")
    return True


def host_evidence(text, catalogs, profiles=False, uri=False, merged=False):
    names, missing = (11, 1) if profiles else (4, 0)
    extra = 20 if profiles and cached_profiles(text) else 0
    if profiles and mixed_profiles(text):
        names = 23
    if profiles and default_profiles(text):
        names, missing, extra = 26, 2, 24
    version, indexed, excluded, matched, alerts, multiple = map(int, single(
        rf"^GFW Host version=([78]) indexed=(\d+) unsupported=(\d+) names={names} matched=(\d+) "
        rf"alerts=(\d+) multiple=(\d+) omitted=0 incomplete=0 invalid=0 limited=0 no_name={missing} other=0 extra={extra}$", text))
    inv = catalogs[2]
    want = (2, 3, 1) if version == 7 else (3, 5, 2)
    # Older standalone runs add two more local controls only to HTTP.
    expected = catalogs[0]["active"] + (2 if uri and not merged else 0)
    if not (inv["active"] == expected == indexed+excluded and inv["indexed"] == indexed
            and inv["unsupported"] == excluded and 2 < indexed <= inv["http"] <= inv["active"]
            and (matched, alerts, multiple) == want):
        raise ValueError("расхождение состава или срабатываний HTTP Host")
    print(f"Теневой индекс HTTP Host {indexed}, профиль {version}, срабатываний {alerts}.")
    if uri:
        if version != 8:
            raise ValueError("неверный профиль для HTTP URI")
        uri_evidence(text, inv, catalogs[3], names+missing)
    return version


def uri_evidence(text, host, inv, requests):
    indexed, excluded = map(int, single(
        rf"^GFW URI indexed=(\d+) unsupported=(\d+) checked={requests} skipped=0 matched=3 alerts=5 overlap=1$", text))
    stream = inv.get("stream", 0)
    if stream or "GFW TCP web " in text:
        actual = int(single(r"^GFW TCP web indexed=([1-9][0-9]*) window=2560 scanned=[0-9]+ bytes=[0-9]+ "
                            r"replays=[0-9]+ alerts=0 overlap=0 deferred=0$", text))
        if actual != stream:
            raise ValueError("расхождение состава TCP-индекса")
    readers = inv.get("readers", 0)
    if "bits" in inv or "GFW Flowbits " in text:
        actual = tuple(map(int, single(
            r"^GFW Flowbits bits=([1-9][0-9]*) setters=([1-9][0-9]*) readers=([0-9]+) "
            r"sets=0 alerts=0 deferred=0 incomplete=0$", text)))
        if actual != (inv.get("bits"), inv.get("setters"), readers):
            raise ValueError("расхождение состава правил flowbits")
    if not (host["active"] == inv["active"] == excluded+indexed+inv["hosts"]+stream+readers
            and host["http"] == inv["http"] and host["indexed"] == inv["hosts"]
            and 2 < indexed == inv["uris"] <= inv["http"]-inv["hosts"] and inv["unsupported"] == excluded):
        raise ValueError("расхождение состава индексов URI и Host")
    observed = single(r"URI receipts pcap=([0-9a-f]{64}) frames=(\d+) flows=4 combined=1 separate=1 "
                      r"uri_only=1 host_only=1 missing=0 unexpected=0$", text)
    if observed != single(r"HTTP receipts pcap=([0-9a-f]{64}) frames=(\d+) flows=4 ", text):
        raise ValueError("разные захваты HTTP и URI")
    print(f"Теневой индекс HTTP URI {indexed}, запросов {requests}, срабатываний 5. "
          "Сверены совместные и раздельные события URI и Host.")


def pair_evidence(text, wan, lan, deny, tcp):
    single(r"^GFW pair owner=2 helper=1 shards=2$", text)
    calls, claimed, reclaimed, owner, helper, local, wait = map(int, single(
        r"^GFW pair calls=(\d+) claimed=(\d+) reclaimed=(\d+) owner=(\d+) helper=(\d+) local=(\d+) join_ns=(\d+)$", text))
    confirmed = tuple(map(int, single(
        r"paired inspection verified helper=(\d+) local=(\d+) owner=(\d+)$", text)))
    if not (claimed+reclaimed == calls and 0 < claimed <= helper <= claimed*256
            and reclaimed <= local and confirmed == (helper, local, owner)):
        raise ValueError("нет подтверждения совместной обработки VPP")
    totals = [0]*5
    for i, count in enumerate((owner, helper+local)):
        row = tuple(map(int, single(
            rf"^GFW shard id={i} wan=(\d+) lan=(\d+) udp=(\d+) tcp=(\d+) deny=(\d+)$", text)))
        if min(row) == 0 or row[0]+row[1] != count or row[2]+row[3] != count or row[4] > count:
            raise ValueError("не совпали счётчики потока VPP")
        totals = [a+b for a, b in zip(totals, row)]
    if (totals != [wan, lan, wan+lan-tcp, tcp, deny] or
            len(re.findall(r"^GFW shard ", text, re.M)) != 2 or
            len(re.findall(r"^GFW pair ", text, re.M)) != 2):
        raise ValueError("не совпали счётчики двух потоков VPP и журнала")
    print(f"Помощник обработал {helper} пакетов. Суммарное ожидание владельца {wait/1e6:.2f} мс.")


def http_evidence(text, reference, total, queries, host=0):

    frames = int(single(r"^test=web status=ok flows=4 bytes=200704 frames=(\d+) capture_loss=0$", text))
    single(r"^GFW HTTP evidence=http\.[a-zA-Z0-9]{8}\.pcap$", text)
    evidence = r"pcap=([0-9a-f]{64}) frames=(\d+) flows=4 objects=4 sha256_hits=3 clean=1"
    profile = f" host_profile={host}" if host else r"(?: host_profile=0)?"
    digest, count = single(r"HTTP receipts " + evidence + profile + r" missing=0 unexpected=0$", text)
    if frames != int(count) or not 1 <= frames <= 2048 or total != 2*queries+10009+frames:
        raise ValueError("не совпали захват HTTP, метки IOC и строки ClickHouse")
    print(f"Проверка TCP по захвату LAN. Кадров {frames}, объектов 4, совпадений SHA-256 3. PCAP {digest}")
    if reference is None:
        print("Сравнение с эталоном не проводилось.")
        return frames
    if single(r"^HTTP reference " + evidence + "$", reference) != (digest, count):
        raise ValueError("эталон проверял другой захват")
    if "URI receipts " in text or "URI reference " in reference:
        ref_hash, ref_count, rules = single(
            r"^URI reference pcap=([0-9a-f]{64}) frames=(\d+) indexed=(\d+) uri=5 host=5 differences=0$", reference)
        uri_catalog = [json.loads(row) for row in re.findall(r'^\{"active":.*"uris":.*\}$', text, re.M)]
        if ((ref_hash, ref_count) != (digest, count) or len(uri_catalog) != 1
                or int(rules) != uri_catalog[0]["hosts"]+uri_catalog[0]["uris"]+uri_catalog[0].get("stream", 0)+uri_catalog[0].get("readers", 0)):
            raise ValueError("не совпали захваты или индексы HTTP URI")
        print("Suricata и GFW сопоставили все десять срабатываний URI и Host с одними и теми же кадрами.")
    offsets = single(r"^HTTP alert frame delta 8060=(-?\d+) 8061=(-?\d+) 8063=(-?\d+)$", reference)
    if any(abs(int(v)) >= frames for v in offsets):
        raise ValueError("кадр срабатывания вне захвата")
    print("Состав файловых IOC совпал. Смещение событий эталона в кадрах " + ", ".join(offsets))
    return frames


def failed_ports(source, gateway, debian, exits):
    """Keep capture loss distinct from loss observed on the network."""
    try:
        target = fields(single(r"^(target=.*)$", source))
        tag, n = target["tag"], int(target["planned"])
        if not re.fullmatch(r"[a-f0-9]{8}", tag) or not 1 <= n <= 64 * 65536:
            return
        counters = []
        for dev, raw in (("eth1", gateway), ("eth2", debian)):
            end = fields(single(r"^(port_end .*)$", raw))
            if (end["tag"] != tag or end["dev"] != dev or int(end["planned"]) != n
                    or not 0 < int(end["frames"]) == int(end["captured"]) == int(end["filtered"])
                    or int(end["dropped"]) or int(end["invalid"])):
                print(f"{dev} захват неполный. Локализация потерь по портам невозможна.")
                return
            pair = []
            total = 0
            for d in ("query", "reply"):
                ids = fields(single(rf"^(port_ids direction={d} .*)$", raw))
                unique, missing, repeats = (int(ids[k]) for k in ("unique", "missing", "repeats"))
                if min(unique, missing, repeats) < 0 or unique + missing != n:
                    return
                pair.append(unique)
                total += unique + repeats
                if missing or repeats:
                    print(f"{dev} {d} отсутствует {missing}, повторов {repeats}, "
                          f"первые пропуски {ids['first_missing']}, первый повтор {ids['first_repeat']}.")
            if total != int(end["frames"]) + int(end["joined"]):
                return
            counters.append(pair)
        a, b = counters
        print(f"LAN {tag} уникальных номеров по точкам наблюдения. "
              f"Запросы eth1 → eth2 {a[0]} → {b[0]}, ответы eth2 → eth1 {b[1]} → {a[1]}.")
    except (ValueError, KeyError):
        return


def failed_delivery(source):
    """Localise missing datagrams even when final admission was refused.

    Never substitute host-wide interface counters for receipt of an ID.
    """
    for trial in re.split("^Trial ", source or "", flags=re.M)[1:]:
        targets = re.findall(r"^target=.*$", trial, re.M)
        relays = re.findall(r"^mbps=.*$", trial, re.M)
        if len(targets) != 1 or len(relays) != 1:
            continue
        try:
            f, r = fields(targets[0]), fields(relays[0])
            if f["tag"] != r["tag"]:
                continue
            counts = [int(x) for x in (f["sent"], r["q_tx"], r["q_unique"], r["r_tx"],
                                        r["r_unique"], r["relay_tx"], f["received"])]
            if len(set(counts)) > 1:
                print(f"Диагностика {f['tag']} по пакетам. Генератор → пересылка запроса → "
                      "приём запроса → ответ → приём ответа → внешняя отправка → генератор")
                print(" → ".join(map(str, counts)))
                if counts[0] > counts[1]:
                    print("До входа VPP не дошло запросов", counts[0]-counts[1])
                if counts[-2] > counts[-1]:
                    print("После отправки ретранслятором не получено ответов", counts[-2]-counts[-1])
                for label, marker in (("Источник", "source_qdisc"), ("Сокеты", "source_udp"), ("Стенд", "kernel")):
                    rows = re.findall("^" + marker + r" .*$", trial, re.M)
                    if len(rows) == 1:
                        stats = fields(rows[0])
                        keys = ("rx_packets", "tx_packets", "drops", "qdisc_drops", "rx_dropped", "tx_dropped",
                                "InErrors", "SndbufErrors", "RcvbufErrors")
                        print(label, "интерфейс и UDP за интервал", *(f"{k}={int(stats[k])}" for k in keys if k in stats))
        except (KeyError, ValueError):
            continue


def runtime_profile(text, queries, replies):
    """Native AF_PACKET lab. clear runtime runs after controls and before load.
    VPP clocks for nested output nodes can overlap. Do not sum node costs.
    """
    required = {"af-packet-input": queries+replies, "gfw-native-input": queries,
                "gfw-audit": replies, "host-wanp-tx": queries, "host-lanp-tx": replies,
                "nat44-ed-in2out": queries, "nat44-ed-out2in": replies}
    mode = re.findall(r"^GFW TX owner=(\d+) sender=(\d+) ports=(wan|both)$", text, re.M)
    placement = {}
    if "GFW pair owner=" in text:
        if "GFW pair owner=2 helper=1 shards=2" not in text.splitlines():
            raise ValueError("неоднозначное распределение работы VPP")
        dispatch_evidence(text)
        # Inspection alone does not move graph nodes. A confirmed output
        # handoff below may move only the resume and TX nodes.
        placement = dict.fromkeys(required, "2")
    if mode:
        if len(mode) != 1 or mode[0][0] == mode[0][1]:
            raise ValueError("неоднозначная конфигурация TX")
        owner, sender, ports = mode[0]
        required["gfw-tx-handoff"] = required["gfw-tx-resume"] = queries if ports == "wan" else queries+replies
        placement = dict.fromkeys(required, owner)
        placement["gfw-tx-resume"] = placement["host-wanp-tx"] = sender
        if "GFW ring-input " in text:
            required["gfw-tx-ring"] = required["gfw-tx-resume"]
            placement["gfw-tx-ring"] = sender
        if ports == "both":
            placement["host-lanp-tx"] = sender
    samples = {node: {} for node in required}
    workers = {}
    core = None
    header = False
    for line in text.splitlines():
        worker = re.fullmatch(r"Thread (\d+) \S+ \(lcore (\d+)\)\s*", line)
        if worker:
            core = int(worker[2])
            if worker[1] in workers or core in workers.values():
                raise ValueError("повтор потока или ядра VPP")
            workers[worker[1]] = core
            header = False
            continue
        fields = line.split()
        if not fields or core is None:
            continue
        if fields[:2] == ["Name", "State"]:
            header = fields[2:] == ["Calls", "Vectors", "Suspends", "Packet-Clocks", "Vectors/Call"]
            continue
        name = fields[0]
        if name not in required:
            continue
        if not header or len(fields) != 7 or core in samples[name]:
            raise ValueError(f"неоднозначные показатели VPP для {name}")
        calls, count, suspends = map(int, fields[2:5])
        clocks = float(fields[5])
        if calls <= 0 or count <= 0 or suspends or clocks <= 0 or not math.isfinite(clocks):
            raise ValueError(f"неверные показатели VPP для {name}")
        if placement and core != workers.get(placement[name]):
            raise ValueError(f"{name} обработан вне назначенного потока")
        samples[name][core] = (calls, count, clocks)
    if "GFW pair owner=" in text and "1" not in workers:
        raise ValueError("нет второго потока VPP")
    for name, expected in required.items():
        if not expected or sum(v[1] for v in samples[name].values()) != expected:
            raise ValueError(f"объём пакетов {name} не совпал с трафиком нагрузки")
    print("VPP за нагрузку. Packet-Clocks по узлам могут перекрываться.")
    for name, cores in samples.items():
        for core, (calls, count, clocks) in sorted(cores.items()):
            print(f"CPU {core} {name} пакетов={count} вызовов={calls} "
                  f"пакетов/вызов={count/calls:.2f} Packet-Clocks={clocks:g}")


def wal_allocation_evidence(text, blocks, rows, payload, required):
    if not required and "GFW WAL allocation" not in text:
        return
    allocated, grows, retries, errno = map(int, single(
        r"^GFW WAL allocation bytes=(\d+) grows=(\d+) fence_retries=(\d+) fence_errno=(\d+)$", text))
    # Cumulative successful reservations. Includes the 4 KiB segment header,
    # possibly schema and unused capacity, never the transient upload memfd.
    if (errno or grows > blocks or not 0 < blocks <= rows or payload <= 0
            or not payload + 4096*blocks <= allocated <= 768*rows + 5120*blocks):
        raise ValueError("расхождение резервирования WAL или ошибка fsync каталога")
    print(f"За весь прогон WAL зарезервировал {allocated} байт. "
          f"Расширено сегментов {grows}, повторов fsync каталога {retries}.")


def acl_evidence(text, extra, native, tls, profiles):
    if not extra and "GFW ACL verified" not in text:
        return
    if not native or extra not in (10000, 100000, 200000) or re.findall(
            r"^GFW ACL verified .*$", text, re.M) != [
            f"GFW ACL verified wan={extra} lan={extra} mismatches=0"]:
        raise ValueError("нет однозначного подтверждения всех дополнительных правил ACL в VPP")
    if re.findall(r"^GFW audit wan .*$", text, re.M) != [
            f"GFW audit wan {10005+tls+profiles+extra} lan {4+extra}"]:
        raise ValueError("не совпало число загруженных правил VPP")


def delivery_evidence(text, total, expected=None):
    """Check all measured rows, including rejected external runs with partial traffic."""
    if not expected and not any(k in text for k in ("GFW latency ", "GFW delivery ", "GFW requested delivery ")):
        return None
    if (text.count("GFW delivery ") != 1 or text.count("GFW requested delivery ") != 1 or
            text.count("GFW latency ") != 2 or "WAL grouping" in text or total <= 0):
        raise ValueError("неоднозначный режим измерения WAL")
    requested = single(r"^GFW requested delivery (measure|bounded|adaptive)$", text)
    mode, target, budget, backoffs, wait = single(
        r"^GFW delivery mode=(measure|bounded|adaptive) target=(\d+) budget_ms=(\d+) backoffs=(\d+) wait_us=(\d+)$", text)
    if (requested != mode or expected and mode != expected or
            (target, budget) != {"measure": ("32768", "160"), "bounded": ("16384", "96"),
                                "adaptive": ("24576", "128")}[mode] or
            int(backoffs) > total or mode == "measure" and (int(backoffs) or int(wait))):
        raise ValueError("не совпали параметры ожидания WAL")
    result = {}
    previous = None
    for stage in ("durable", "confirmed"):
        rows, mid, high, tail, peak, clipped = map(int, single(
            rf"^GFW latency stage={stage} rows=(\d+) invalid=0 p50_ms=(\d+) p95_ms=(\d+) "
            r"p99_ms=(\d+) max_us=(\d+) ge4096=(\d+)$", text))
        stats = mid, high, tail, peak, clipped
        if (rows != total or not 0 <= mid <= high <= tail <= min(4096, peak//1000) or
                not peak or not 0 <= clipped <= rows or bool(clipped) != (peak >= 4096000) or
                any((value == 4096) != (100*(rows-clipped) < pct*rows)
                    for value, pct in zip(stats, (50, 95, 99))) or
                previous and any(a > b for a, b in zip(previous, stats))):
            raise ValueError(f"не подтверждено распределение задержки {stage}")
        previous = result[stage] = stats
    return result


def volume_evidence(text):
    allocated = int(single(r"^GFW WAL reserve bytes=8589934592 allocated=(\d+)$", text))
    parent, loop = single(r"^GFW WAL volume ext4 backing=(\d+:\d+) loop=(7:\d+) direct=1$", text)
    if allocated < 8589934592 or loop == parent or "Retained lab WAL" in text:
        raise ValueError("резерв WAL не подтверждён или остались файлы")
    single(r"^GFW WAL volume detached$", text)
    return parent, loop


DB_LAYOUTS = {"base": (5, 10485760, 0), "batch": (12, 10485760, 0),
              "compact": (12, 67108864, 0), "sync": (12, 67108864, 1), "full": (12, 67108864, 1)}


def part_evidence(text, total, expected):
    name, base, wide, fence = single(r"^GFW DB layout=(\w+) base=(\d+) wide=(\d+) fsync=([01])$", text)
    if name != expected or DB_LAYOUTS.get(name) != (int(base), int(wide), int(fence)):
        raise ValueError("настройки MergeTree отличаются от выбранных")
    if name == "full" or "GFW DB merge_fsync_rows=" in text:
        if int(single(r"^GFW DB merge_fsync_rows=([01])$", text)) != int(name == "full"):
            raise ValueError("профиль синхронизации слияний не подтверждён")
    starts, ends, created = {}, {}, {}
    for line in re.findall(r"^GFW part\t(.+)$", text, re.M):
        kind, part, clock, duration, rows, size, error = line.split("\t")
        when, elapsed, count, nbytes = map(int, (clock, duration, rows, size))
        if error != "0" or when <= 0 or min(elapsed, count, nbytes) < 0:
            raise ValueError("ошибка создания или объединения частей ClickHouse")
        if kind == "MergePartsStart" and part not in starts:
            starts[part] = when
        elif kind == "MergeParts" and part in starts and part not in ends and starts[part] <= when:
            ends[part] = when, count, nbytes
        elif kind == "NewPart" and part not in created and count and nbytes:
            created[part] = count, nbytes
        else:
            raise ValueError("ошибка последовательности в system.part_log")
    inserted = sum(x[0] for x in created.values())
    merged = sum(x[1] for x in ends.values())
    active = re.findall(r"^GFW active\t(Compact|Wide)\t(\d+)\t(\d+)\t(\d+)$", text, re.M)
    if not inserted or inserted != total or sum(int(x[2]) for x in active) != total:
        raise ValueError("сумма строк в частях ClickHouse не совпадает с аудитом")
    for event, count, rows in (("NewPart", len(created), inserted), ("MergeParts", len(ends), merged)):
        if count and tuple(map(int, single(r"^ClickHouse parts\t"+event+r"\t(\d+)\t(\d+)\t\d+\t\d+$", text))) != (count, rows):
            raise ValueError("неполный журнал частей ClickHouse")
    return dict(new=len(created), merges=len(ends), unfinished=len(starts)-len(ends),
                created_bytes=sum(x[1] for x in created.values()), merged_bytes=sum(x[2] for x in ends.values()),
                merged_rows=merged, active=sum(int(x[1]) for x in active),
                spans=[(starts[part], end[0]) for part, end in ends.items()])


def storage_evidence(text, total, layout, volume):
    if volume:
        volume_evidence(text)
    parts = part_evidence(text, total, layout)
    samples = [json.loads(row) for row in re.findall(r"^GFW load (.*)$", text, re.M)]
    if len(samples) < 2:
        raise ValueError("нет замеров записи на диск")
    offsets = []
    for s in samples:
        if type(s.get("wall_us")) is not int or not s.get("db_wbytes") or not s.get("wal_device"):
            raise ValueError("неполный замер записи на диск")
        offsets.append(s["wall_us"] - round(s["monotonic_s"] * 1e6))
    if max(offsets)-min(offsets) > 25000:
        raise ValueError("часы ClickHouse и WAL расходятся")
    intervals = []
    for a, b in zip(samples, samples[1:]):
        wal = device_interval(a, b)
        backing = device_interval(a, b, "backing_device") if volume else wal
        db, db2 = a["db_wbytes"], b["db_wbytes"]
        if (not wal or not backing or not db.keys() <= db2.keys() or b["wall_us"] <= a["wall_us"]
                or any(type(v) is not int or v < 0 for v in [*db.values(), *db2.values()])
                or any(db2[k] < v for k, v in db.items())):
            raise ValueError("пропуск или сброс счётчиков I/O")
        speed = (sum(db2.values())-sum(db.values())) / (1048576*(b["monotonic_s"]-a["monotonic_s"]))
        merges = sum(x < b["wall_us"] and y > a["wall_us"] for x, y in parts["spans"])
        intervals.append(dict(end=b["elapsed_s"], mb=backing[0], depth=backing[1], db=speed,
                              wal=wal[0], merges=merges))
    parts["intervals"] = intervals
    return parts


def wal_timeline(text, total, expected_slots=None):
    """Validate immutable per-block timings. Uploaders can finish out of order."""
    disk = "GFW requested WAL ext4" in text or "GFW WAL mount=" in text
    if disk:
        single(r"^GFW requested WAL ext4$", text)
        single(r"^GFW WAL mount=ext4$", text)
    slots, touched = 16, None
    if "GFW WAL slots=" in text or expected_slots:
        slots, touched = map(int, single(r"^GFW WAL slots=(16|128) touched=(\d+)$", text))
        if (not 1 <= touched <= slots or text.count("GFW WAL slots=") != 1
                or (expected_slots and slots != expected_slots)
                or (slots == 128 and (not disk or "GFW WAL volume ext4 " not in text))):
            raise ValueError("не подтверждена ёмкость очереди WAL")
    if touched is None and not disk and not any(tag in text for tag in ("GFW drain ", "GFW segment ", "GFW page ")):
        return None  # earlier plugins
    last, durable, confirmed, blocks, limit = map(int, single(
        r"^GFW drain last=(\d+) durable=(\d+) confirmed=(\d+) segments=(\d+) limit=(512|65536)$", text))
    paged = limit == 65536
    claimed = claimed_rows = join_limit = 0
    if "GFW WAL joined=" in text:
        groups, paired_count, cap = single(
            r"^GFW WAL joined=(\d+) joined_rows=(\d+)(?: limit_rows=(16384|131072))?$", text)
        claimed, claimed_rows, join_limit = int(groups), int(paired_count), int(cap or 131072)
        if text.count("GFW WAL joined=") != 1 or not paged or claimed*2 > blocks:
            raise ValueError("неверное число совместных вставок WAL")
    adjacent = "GFW WAL adjacent=" in text
    if adjacent:
        single(r"^GFW WAL adjacent=1$", text)
        if text.count("GFW WAL adjacent=") != 1 or join_limit != 131072:
            raise ValueError("неверный режим соседних блоков WAL")
    senders = 2
    striped = "GFW WAL stripe=" in text
    if striped:
        single(r"^GFW WAL stripe=single$", text)
        if adjacent or join_limit or text.count("GFW WAL stripe=") != 1 or "GFW WAL uploaders=" not in text:
            raise ValueError("неверный режим одиночных сегментов WAL")
    if "GFW WAL uploaders=" in text:
        if not (adjacent or striped) or text.count("GFW WAL uploaders=") != 1:
            raise ValueError("неверный режим отправителей WAL")
        single(r"^GFW WAL uploaders=4$", text)
        senders = 4
    read_pair = "GFW WAL paired_reads=" in text
    if read_pair:
        reads, read_rows = map(int, single(r"^GFW WAL paired_reads=(\d+) paired_read_rows=(\d+)$", text))
        if (not adjacent or text.count("GFW WAL paired_reads=") != 1
                or (reads, read_rows) != (claimed, claimed_rows)):
            raise ValueError("расхождение парных сверок WAL")
    workers, paired, helper_rows = 1, 0, 0
    if "GFW WAL encoders=" in text:
        workers, paired, helper_rows, wait, cpu, helper_cpu = map(int, single(
            r"^GFW WAL encoders=([124]) pairs=(\d+) helper_rows=(\d+) wait_us=(\d+) disk_cpu_us=(\d+) helper_cpu_us=(\d+)$", text))
        if (text.count("GFW WAL encoders=") != 1 or paired*2 > blocks or
                (paired and (workers != 2 or not paged or not helper_cpu or not cpu)) or
                (not paired and (wait or helper_rows or helper_cpu))):
            raise ValueError("расхождение счётчиков кодировщиков WAL")
    pipeline = None
    if "GFW replay pipeline" in text:
        depth, even, odd = map(int, single(r"^GFW replay pipeline depth=([24]) even_cpu_ns=(\d+) odd_cpu_ns=(\d+)$", text))
        if (text.count("GFW replay pipeline") != 1 or not paged or workers != depth or paired
                or depth > senders*(2 if adjacent else 1)
                or not even or not odd or blocks < 2 or "GFW replay overlap" in text):
            raise ValueError("неверный режим конвейера WAL")
        pipeline = dict(depth=depth, even_cpu_ns=even, odd_cpu_ns=odd, concurrent=0, concurrent_ns=0)
    elif workers == 4:
        raise ValueError("нет параметров конвейера WAL")
    lines, areas = [], []
    if (not 0 < last <= durable <= confirmed < 2**64 or not 1 <= blocks <= total
            or (paged and blocks > limit) or text.count("GFW drain ") != 1):
        raise ValueError("неполная хронология WAL")
    records = iter(re.findall(r"^GFW (?:drain|segment|page) .*$", text, re.M))
    if not next(records, "").startswith("GFW drain "):
        raise ValueError("пропущен заголовок WAL")
    for idx in range(min(limit, blocks)):
        if paged and idx % 128 == 0:
            if next(records, "") != f"GFW page begin={idx} end={min(idx+128, blocks)}":
                raise ValueError("пропущена или нарушена страница WAL")
        entry = next(records, "")
        if not entry.startswith("GFW segment "):
            raise ValueError("пропущен блок WAL")
        lines.append(entry[len("GFW segment "):])
    if (next(records, None) is not None or text.count("GFW segment ") != len(lines)
            or text.count("GFW page ") != ((blocks+127)//128 if paged else 0)):
        raise ValueError("лишние записи хронологии WAL")
    phases = ("набор блока", "ожидание после набора", "подготовка", "кодирование", "синхронизация", "публикация",
              "ожидание выгрузки", "распаковка и проверка", "INSERT", "сверка", "удаление")
    series = {key: [] for key in phases}
    rows = previous = newest = 0
    joined = assisted = combined = combined_rows = 0
    last_request = [None] * senders
    pair_start = None
    lanes = [0] * senders
    pending, older, residence, taken = [], [], [], []
    for i, line in enumerate(lines):
        if paged:
            line, _, area = line.partition(" ram_ns=")
            if not re.fullmatch(r"\d{1,20}", area):
                raise ValueError("нет интеграла очереди в памяти")
            areas.append(int(area))
        if not re.fullmatch(r"\d+(?: \d+){13}", line):
            raise ValueError("неверный формат времён WAL")
        idx, count, first, final, *times = map(int, line.split())
        # A pair shares one dispatch timestamp. Both ranges must already
        # exist at that time, and the second publication must follow the first.
        concurrent = workers == 2 and times[0] == pair_start and not pipeline
        if pipeline:
            # A lane cannot be reused until its predecessor is durable.
            if (i and times[0] <= pair_start) or (i >= depth and times[0] < residence[i-depth][3]):
                raise ValueError("повторное назначение занятого кодировщика WAL")
            if times[0] < previous:
                pipeline["concurrent"] += 1
                pipeline["concurrent_ns"] += previous-times[0]
        if concurrent:
            joined += 1
            assisted += count
            pair_start = None
        else:
            pair_start = times[0]
        # A joint request shares all five timestamps from claim to ACK.
        # Adjacent senders own aligned pairs. A trailing single cannot
        # join the next pair, even if it belongs to the same sender.
        lane = (i // 2 if adjacent else i) % senders
        if times[5] < lanes[lane]:
            if not claimed or not last_request[lane] or last_request[lane][0] != times[5:]:
                raise ValueError("перекрытие отправок WAL")
            if adjacent and (i % 2 == 0 or last_request[lane][2] != i-1):
                raise ValueError("нарушена граница пары WAL")
            if last_request[lane][1]+count > join_limit:
                raise ValueError("превышен размер совместной вставки WAL")
            combined += 1
            combined_rows += last_request[lane][1]+count
            last_request[lane] = None
        else:
            last_request[lane] = (times[5:], count, i)
        if (idx != i or not 1 <= count <= 65536 or not 0 < first <= final <= last
                or first < newest or times[0] < final or not previous <= times[4] <= durable
                or (not pipeline and not concurrent and times[0] < previous)
                or times[-1] > confirmed or times != sorted(times)):
            raise ValueError("нарушена последовательность этапов WAL")
        if paged:
            width = final-first
            low, high = count*(times[4]-final)+width, count*(times[4]-first)-width
            if not low <= areas[-1] <= high or areas[-1] >= 2**64:
                raise ValueError("интеграл очереди расходится со временем блока")
        rows += count
        newest, previous, lanes[lane] = final, times[4], times[-1]
        # Always sample at the same phase, immediately before counting
        # this newly durable segment. Exclude the open batch and avoid
        # counting concurrent HTTP requests twice.
        pending = [(ack, n) for ack, n in pending if ack > times[4]]
        if (len(pending) >= (touched or slots) or
                (i >= slots and residence[i-slots][4] > times[0])):
            raise ValueError("повторное использование занятого слота WAL")
        older.append(sum(n for _, n in pending))
        pending.append((times[-1], count))
        residence.append((count, first, final, times[4], times[-1]))
        taken.append(times[5])
        for key, begin, end in zip(phases, [first, final]+times, [final]+times):
            series[key].append((end-begin)/1e6)
    if (combined, combined_rows) != (claimed, claimed_rows):
        raise ValueError("расхождение совместных вставок WAL")
    if (joined, assisted) != (paired, helper_rows):
        raise ValueError("расхождение параллельных блоков WAL")
    if blocks <= limit:
        if (rows, newest, previous, max(lanes)) != (total, last, durable, confirmed):
            raise ValueError("итог очереди расходится с сегментами WAL")
    elif not blocks-512 <= total-rows <= (blocks-512)*65536:
        raise ValueError("неверный остаток за пределами выборки WAL")
    if touched and touched > blocks:
        raise ValueError("слотов использовано больше, чем блоков WAL")
    return dict(blocks=blocks, senders=senders, pipeline=pipeline, joined=combined, joined_rows=combined_rows, join_limit=join_limit, adjacent=adjacent, read_pair=read_pair,
                sampled=len(lines), slots=slots, touched=touched, wal_ms=(durable-last)/1e6,
                ack_ms=(confirmed-last)/1e6, phases=series, older=older, ext4=disk, residence=residence, taken=taken, ram_ns=areas)


def queue_history(stats, controls):
    """Integrate actual per-row residence, ending at the last input, before drain.

    Cut only between WAL blocks. That lets us split an exact block sum
    across windows without recording individual arrival timestamps.
    """
    if not stats or not stats.get("ram_ns") or stats["sampled"] != stats["blocks"]:
        raise ValueError("нет полной хронологии очереди WAL")
    blocks, areas = stats["residence"], stats["ram_ns"]
    if not 0 <= controls < sum(b[0] for b in blocks) or len(areas) != len(blocks):
        raise ValueError("неверное число строк в хронологии WAL")
    taken = stats.get("taken", ())
    if len(taken) != len(blocks) or any(not b[3] <= t <= b[4] for b, t in zip(blocks, taken)):
        raise ValueError("нет согласованных отметок начала выгрузки WAL")
    # Skip a block mixing controls and load. Carry over its remaining
    # occupancy along with any earlier blocks still awaiting confirmation.
    pos, skipped = 0, 0
    while skipped < controls:
        skipped += blocks[pos][0]
        pos += 1
    stop = blocks[-1][2]
    if pos == len(blocks) or blocks[pos][1] >= stop:
        raise ValueError("недостаточно блоков данных для хронологии очереди")
    start = blocks[pos][1]
    span = stop-start
    # Three windows on short runs, minute targets on sustained runs.
    step = min(60_000_000_000, (span+2)//3)
    if span > 24*3600*10**9:
        raise ValueError("неверная длительность хронологии WAL")
    cuts = [(pos, start)]
    target = start+step
    for i in range(pos+1, len(blocks)):
        first = blocks[i][1]
        if first >= target and first < stop:
            cuts.append((i, first))
            target += ((first-target)//step+1)*step
    cuts.append((len(blocks), stop))
    windows = []
    pending = 0
    # Carry pending controls forward. At each cut, include receipts at
    # that timestamp but admit the next input block in the next window.
    ram_start = sum(n for n, _, _, durable, _ in blocks[:pos] if durable > start)
    disk_start = sum(n for n, _, _, durable, ack in blocks[:pos] if durable <= start < ack)
    for (begin, lo), (end, hi) in zip(cuts, cuts[1:]):
        ram = disk = ram_end = disk_end = waiting = waiting_end = 0
        while pending < begin and blocks[pending][4] <= lo:
            pending += 1
        for i in range(pending, end):
            n, _, _, durable, ack = blocks[i]
            if i < begin:
                ram += n*max(0, min(durable, hi)-lo)
            else:
                ram += areas[i]-n*max(0, durable-hi)
            disk += n*max(0, min(ack, hi)-max(durable, lo))
            # Rows remain on disk during INSERT, readback and release.
            # Only the prefix before a sender takes ownership is waiting.
            waiting += n*max(0, min(taken[i], hi)-max(durable, lo))
            if durable > hi:
                ram_end += n
            elif ack > hi:
                disk_end += n
                if taken[i] > hi:
                    waiting_end += n
        arrivals = sum(b[0] for b in blocks[begin:end])
        wal_rows = ram_start + arrivals - ram_end
        ack_rows = disk_start + wal_rows - disk_end
        if min(wal_rows, ack_rows) < 0:
            raise ValueError("нарушен баланс очередей WAL")
        windows.append(dict(begin_ns=lo-start, end_ns=hi-start, rows=arrivals,
                            wal_rows=wal_rows, ack_rows=ack_rows, ram_end=ram_end, disk_end=disk_end,
                            waiting_end=waiting_end, inflight_end=disk_end-waiting_end,
                            waiting_ns=waiting, inflight_ns=disk-waiting,
                            waiting=waiting/(hi-lo), inflight=(disk-waiting)/(hi-lo),
                            ram_ns=ram, disk_ns=disk, ram=ram/(hi-lo), disk=disk/(hi-lo)))
        ram_start, disk_start = ram_end, disk_end
    return windows


def durable_occupancy(stats, controls):
    """Time-weighted WAL backlog. Each durable block counts until its own ACK."""
    if controls < 0 or stats["sampled"] != stats["blocks"]:
        return None
    blocks, start, seen = stats["residence"], None, 0
    for count, first, _, _, _ in blocks:
        if seen >= controls:
            start = first
            break
        seen += count
    if start is None or blocks[-1][2]-start < 3:
        return None
    # Ignore the open tail after the last packet. Keep overlapping, earlier
    # blocks even if they contain controls and ACK after data starts.
    cuts = [start + (blocks[-1][2]-start)*i//3 for i in range(4)]
    return [sum(n*max(0, min(ack, hi)-max(durable, lo)) for n, _, _, durable, ack in blocks)/(hi-lo)
            for lo, hi in zip(cuts, cuts[1:])]


def print_timeline(stats):
    print(f"От последней строки до завершения WAL {stats['wal_ms']:.3f} мс, "
          f"до последнего подтверждения ClickHouse {stats['ack_ms']:.3f} мс.")
    if stats.get("touched"):
        print(f"Использовано слотов WAL {stats['touched']} из {stats['slots']}.")
    print(f"Замеры по первым {stats['sampled']} из {stats['blocks']} блоков, мс.")
    older = stats["older"]
    print(f"Блоков с неподтверждёнными предыдущими записями {sum(bool(v) for v in older)}. "
          f"Максимальный остаток предыдущих блоков {max(older)} строк.")
    for label, delays in stats["phases"].items():
        ordered = sorted(delays)
        p95 = ordered[math.ceil(0.95*len(ordered))-1]
        print(f"{label} · p50 {statistics.median(ordered):.3f}, p95 {p95:.3f}, максимум {ordered[-1]:.3f}")


def stall_evidence(text, tags, total):
    line = fields(single(r"^(GFW WAL test-stall .+)$", text))
    # Earlier runners printed this same readback both explicitly and via
    # their "mismatch" filter. Never merge inconsistent records.
    receipts = re.findall(r"^ *\S+\.go:\d+: (direct hold .+)$", text, re.M)
    if len(receipts) not in (1, 2) or len(set(receipts)) != 1:
        raise ValueError("нет однозначного подтверждения диапазона WAL")
    readback = fields(receipts[0])
    tag = line.pop("tag")
    if list(tags) != [tag] or readback.pop("tag") != tag:
        raise ValueError("измерение задержки WAL относится к другому прогону")
    f = {k: int(v) for k, v in line.items()}
    start, end, tail = f["head_before"], f["head_after"], f["tail"]
    count = end - start
    wan, lan = f["wan"], f["lan"]
    if (f["hold_us"] < 500000 or not 0 <= f["ack_before"] <= f["ack_after"] <= tail
            or not 131072 <= tail < start < end <= total or not 0 < f["written"] <= tail
            or min(wan, lan) <= 0 or count != wan + lan
            or any(f[k] for k in ("bad", "advanced", "sync_error"))):
        raise ValueError("нарушена граница записи WAL или остановлена обработка пакетов")
    if {k: int(v) for k, v in readback.items()} != dict(
            first=start+1, last=end, unique=count, wan=wan, lan=lan, mismatches=0):
        raise ValueError("не совпали записи за время задержки WAL")
    counters = re.findall(r"^GFW WAL async acked (\d+) pending 0 lost 0 uncertain 0 errors 0 "
                          r"peak \d+ capacity (\d+) high-water (\d+)$", text, re.M)
    if not counters:
        raise ValueError("нет итоговых счётчиков кольца")
    acked, capacity, high = map(int, counters[-1])
    if acked != total or not end-tail <= high <= capacity == 524288:
        raise ValueError("не согласуется заполнение кольца при задержке WAL")
    print(f"Задержка WAL {f['hold_us']/1000:.3f} мс. "
          f"За паузу в кольцо поступило {wan} WAN и {lan} LAN. "
          f"Ранних подтверждений нет. ClickHouse подтвердил диапазон {start+1}–{end}.")


def report(text, hour=False, measurements=False, require_windows=False, source=None, reference=None,
           profile=False, l7_compare=False, l7_hosts=False, l7_apps=None, l7_cache=False, l7_defaults=False, uri=False,
           feed_local=None, feed_sha=None, acl_extra=0, wal_allocation=False, decisions=False, ports=None,
           wal_stall=False, source_native=False, dispatch=None, tx_ring=False, delivery=None, wal_disk=False,
           wal_volume=False, db_layout=None, queue_history_required=False, wal_slots=None):
    errors = []

    def check(ok, detail):
        if not ok:
            errors.append(detail)

    def one(pattern):
        found = set(re.findall(pattern, text, re.M))
        if len(found) != 1:
            raise ValueError(f"нет однозначного подтверждения {pattern.split('(')[0]}")
        return found.pop()

    if ports is not None:
        if not source or len(ports) != 3:
            raise ValueError("нет журналов источника или обоих портов")
        try:
            port_evidence(source, *ports)
        except (ValueError, KeyError) as exc:
            failed_ports(source, *ports)
            errors.append(str(exc))
    try:
        if wal_allocation and "GFW WAL backend=VPP " not in text:
            raise ValueError("нет прямой записи VPP для проверки WAL")
        merged = feed_evidence(text, feed_local, feed_sha, reference)
        if merged and (not uri or not reference):
            raise ValueError("для сверки Feed нужны --uri и --reference с полной политикой ET")
        lines = re.findall(r"^mbps=.*$", text, re.M)
        if not lines:
            raise ValueError("генератор не выдал итогов")
        totals = dict(q=[0, 0], r=[0, 0])
        trials = []
        flows = set()
        tags = {}
        for line in lines:
            raw = fields(line)
            # Match directIdentity.addTrial. A wire tag is eight literal
            # lower-case hex characters. Preserve leading zeroes.
            tag = raw.pop("tag", None)
            if tag is not None:
                if not re.fullmatch(r"[0-9a-f]{8}", tag) or tag in tags:
                    raise ValueError(f"неверная или повторная метка прогона {tag!r}")
            p = {k: number(v) for k, v in raw.items() if not k.endswith("_by_flow")}
            rate, sec, plan = p["mbps"], p["seconds"], p["planned"]
            if tag is not None:
                tags[tag] = p
            title = f"{rate}:{sec}"
            trials.append((title, plan))
            if "tx_cpu_us" in p:
                for role in ("tx", "rx", "server"):
                    cpu, wait = p[role+"_cpu_us"], p[role+"_wait_us"]
                    check(cpu > 0 and wait >= 0, title + " неверные замеры планировщика")
                    print(f"{title} {role} CPU {cpu/1000:.2f} мс, ожидание запуска {wait/1000:.2f} мс")
            flows.add(p["flows"])
            check(0 < p["send_ms"] and p.get("relay_errors", 0) == 0 and p.get("relay_tx", plan) == plan,
                  title + " неверное время или ошибка ретрансляции")
            check(rate > 0 and sec > 0 and plan == rate*1000000*sec//BITS and plan >= p["flows"] > 0,
                  title + " неверный план")
            check(p["q_tx"] + p["q_txerr"] + p["unsent"] == plan and
                  p["r_tx"] + p["r_txerr"] == p["q_unique"], title + " нарушен баланс отправки")
            print(f"{title} план={plan} не отправлено={p['unsent']} "
                  f"отправка={p['send_ms']} мс ожидание={p['drain_ms']} мс всего={p['total_ms']} мс")
            check(p["unsent"] == 0 and p["nat_flows"] == p["flows"], title + " недоотправка или NAT")
            for k in ("drain_timeout", "server_pending", "client_pending", "client_udp_drops",
                      "server_udp_drops", "nat_errors"):
                check(not p[k], f"{title} {k}={p[k]}")
            for d, name, suffix in (("q", "Запросы", "queries"), ("r", "Ответы", "replies")):
                tx, rx = p[d+"_tx"], p[d+"_unique"]
                live, tail = p["live_"+suffix], p["tail_"+suffix]
                speed, avg = p[d+"_live_mbps"], p[d+"_avg_mbps"]
                print(f"  {name} отправлено={tx} принято={rx} потери={p[d+'_lost']} "
                      f"дубли={p[d+'_dup']} после окна={tail} окно={speed} с ожиданием={avg} Мбит/с")
                for k in ("lost", "dup", "extra", "bad", "peer", "txerr", "rxerr"):
                    check(not p[d+"_"+k], f"{title} {d}_{k}={p[d+'_'+k]}")
                check(tx == rx == plan and live + tail == rx and p[d+"_complete_flows"] == p["flows"],
                      title + " неполная доставка " + d)
                elapsed = max(sec*1000, p["send_ms"])
                check(0 < elapsed <= p["total_ms"] + .01 and p["total_ms"] > 0 and
                      abs(speed*elapsed - live*BITS/1000) <= .00051*elapsed + .006*speed and
                      abs(avg*p["total_ms"] - rx*BITS/1000) <= .00051*p["total_ms"] + .006*avg,
                      title + " скорость не соответствует счётчикам " + d)
                totals[d][0] += tx
                totals[d][1] += rx
                if hour or sec >= 3600:
                    hour = True
                    check(len(lines) == 1 and (rate, sec) == (1000, 3600) and
                          min(speed, avg) >= 999 and abs(p["send_ms"]-3600000) <= 1000 and
                          p["drain_ms"] <= 1000 and p["total_ms"] <= 3601000,
                          "требуется один непрерывный 1000:3600, ≥999 Мбит/с, отставание ≤1 с")

        dns = one(r"direct DNS flows=.*$")
        f = fields(dns)
        check(flows == {int(f["flows"])}, "не совпало число потоков")
        for side, d in (("wan", "q"), ("lan", "r")):
            tx, logged, rx = (int(f[side+"_"+k]) for k in ("tx", "logged", "received"))
            print(f"DNS {side} отправлено={tx} в журнале={logged} принято={rx} "
                  f"разница отправка−журнал={tx-logged} журнал−приём={logged-rx}")
            check([tx, rx] == totals[d] and tx == logged == rx, "расхождение DNS " + side)
        check(all(f[k] == "0" for k in ("wrong_flow_counts","missing_controls","unexpected_traces"))
              and "partial_id_sets=[false false]" in dns, "неполная сверка DNS")
        # A single summary reconciles all trial send maps with ClickHouse.
        # Reject even repeated identical summaries and orphaned evidence.
        windows(text, tags, require_windows)
        identities = re.findall(r"\bdirect identity\b.*$", text, re.M)
        if tags or identities:
            check(len(tags) == len(lines), "метки есть не у всех прогонов")
            q, r = totals["q"][0], totals["r"][0]
            expected = (f"direct identity tags={len(tags)} flows={f['flows']} "
                        f"wan_tx={q} wan_verified={q} lan_tx={r} lan_verified={r} "
                        "duplicates=0 missing=0 unexpected=0")
            check(identities == [expected], "отсутствует или не совпадает сверка меток DNS")
        vpp, ch, lan, wan = map(int, one(r"direct committed VPP=(\d+) ClickHouse=(\d+) lan=(\d+) wan=(\d+) unique serials verified"))
        print(f"Весь аудит VPP={vpp} ClickHouse={ch} разница={vpp-ch}")
        check(vpp == ch == lan+wan and lan >= int(f["lan_logged"]) and wan >= int(f["wan_logged"]),
              "расхождение VPP и ClickHouse")
        delays = delivery_evidence(text, vpp, delivery)
        timeline = wal_timeline(text, vpp, wal_slots)
        if (wal_disk or wal_volume or db_layout) and not (timeline and timeline["ext4"] and delays):
            raise ValueError("нет подтверждения записи WAL на ext4")
        if queue_history_required or (hour and timeline):
            if len(lines) != 1 or not delays:
                raise ValueError("для истории очереди нужен один прогон с измерением задержек")
            history = queue_history(timeline, vpp-totals["q"][0]-totals["r"][0])
            if hour and (len(history) < 59 or history[-1]["end_ns"] < 3598*10**9
                         or max(w["end_ns"]-w["begin_ns"] for w in history) > 61*10**9):
                raise ValueError("неполное покрытие часовой нагрузки хронологией WAL")
            for w in history:
                print(f"Очередь {w['begin_ns']/1e9:.3f}–{w['end_ns']/1e9:.3f} с, среднее по времени "
                      f"в памяти {w['ram']:.0f}, записано в WAL до подтверждения {w['disk']:.0f}, "
                      f"всего {w['ram']+w['disk']:.0f} строк")
                seconds = (w["end_ns"]-w["begin_ns"])/1e9
                print(f"Поступило {w['rows']/seconds:.0f}, записано в WAL {w['wal_rows']/seconds:.0f}, "
                      f"подтверждено {w['ack_rows']/seconds:.0f} строк/с. "
                      f"Остаток в RAM {w['ram_end']}, в WAL {w['disk_end']} строк. "
                      f"Из них в WAL ждут отправителя {w['waiting_end']}, в работе {w['inflight_end']}.")
        if db_layout:
            disk = storage_evidence(text, vpp, db_layout, wal_volume)
            mean = durable_occupancy(timeline, vpp-totals["q"][0]-totals["r"][0])
            if mean and len(lines) == 1:
                print("Средняя по времени очередь от записи WAL до подтверждения по третям прогона, строк " +
                      " / ".join(f"{value:.0f}" for value in mean))
            busiest = max(disk["intervals"], key=lambda x: x["depth"])
            print(f"ClickHouse создал частей {disk['new']}, завершил слияний {disk['merges']}, "
                  f"обработал повторно {disk['merged_rows']} строк. Активных частей {disk['active']}.")
            print(f"Пик глубины очереди основного диска {busiest['depth']:.2f}. "
                  f"За этот интервал диск записывал {busiest['mb']:.2f} МиБ/с, "
                  f"cgroup ClickHouse {busiest['db']:.2f} МиБ/с. "
                  f"Пересечений с завершёнными слияниями {busiest['merges']}.")
        elif wal_volume:
            volume_evidence(text)
        if timeline:
            print_timeline(timeline)
        if delays:
            single(r"^GFW WAL backend=VPP encoding=Native upload=sendfile$", text)
            for phase, values in delays.items():
                label = "Запись WAL" if phase == "durable" else "Подтверждение ClickHouse"
                mid, high, tail, peak, clipped = values
                print(f"{label} от постановки в очередь, мс. p50 {mid}, p95 {high}, p99 {tail}, "
                      f"максимум {peak/1000:.3f}. От 4096 мс {clipped} из {vpp}.")
        n, left, right, passed, deny = map(int, one(r"direct reconciled (\d+) unique VPP IDs, lan=(\d+) wan=(\d+) egress=(\d+) deny=(\d+)"))
        check((n, left, right) == (ch, lan, wan) and passed + deny == n, "не совпали решения VPP")
        native = "GFW engine=native DNS=GFW IPS=GFW NAT=VPP" in text.splitlines()
        if not native:
            acl_evidence(text, acl_extra, False, False, False)
        uri = uri or any(marker in text for marker in ('"uris":', 'GFW URI ', 'URI receipts '))
        check(not uri or (native and 'GFW Host version=8 ' in text and 'HTTP receipts ' in text),
              "нет подтверждения проверки URI в VPP")
        remote = native and ("Placement external=" in text or "relay_tx=" in text)
        paired_relay = remote and "GFW pair owner=2 helper=1 shards=2" in text.splitlines()
        combined = dispatch_evidence(text, dispatch, tx_ring)
        if combined and not (paired_relay and uri and ports is not None and "direct decisions " in text):
            raise ValueError("для совместной проверки и TX нужны порты, решения и внешний стенд с URI")
        if paired_relay and "paired inspection verified " not in text:
            raise ValueError("не подтверждена совместная обработка VPP с внешним источником")
        if combined:
            frames, peak, elapsed, longest = map(int, single(
                rf"^GFW dispatch ports={combined} frames=(\d+) peak=(\d+) enqueue_ns=(\d+) longest_ns=(\d+)$", text))
            channel = "кольцо индексов" if "GFW buffer-ring " in text else "очередь VPP"
            print(f"Вывод {combined}, {channel}. Векторов {frames}, пик {peak} буферов, "
                  f"постановка в очередь {elapsed/1e6:.3f} мс, максимум {longest/1e6:.3f} мс.")
        if decisions or "GFW L7 switch " in text or "direct decisions " in text:
            old, new = decision_evidence(text, n)
            check(native, "для проверки решений требуется GFW в VPP")
            l7_cache = True
            print(f"Решения ACL, L7 и UDP IPS сверены для {n} пакетов. Ревизия 217 — {old}, 218 — {new}.")
        l7_defaults = l7_defaults or default_profiles(text)
        profiles = l7_defaults or l7_cache or cached_profiles(text) or bool(l7_apps) or mixed_profiles(text) or l7_hosts or any(marker in text for marker in (
            "GFW L7 host shadow", "test=profiles ", "Linux nDPI host reference", "host shadow receipts"))
        if profiles or l7_compare or re.search(r"^L7 (?:serial|rejected|missing)|\bdirect L7 ", text, re.M):
            if not (native and (not remote or paired_relay) and len(lines) == len(tags) == 1
                    and f["flows"] == "64" and "paired inspection verified " in text):
                raise ValueError("неверный режим сравнения L7")
            l7_evidence(text)
            if profiles and "GFW Host version=8 " not in text:
                raise ValueError("нет индекса HTTP Host для теневых групп")
            print("Выборка L7 и nDPI 4.2 совпала с журналом. 5 контрольных решений, "
                  "64 пары под нагрузкой, 12 отрицательных проверок.")
        if remote:
            check("External relay ready" in text.splitlines() and "Placement external=1 " in text
                  and (paired_relay or "GFW TX owner=" in text)
                  and len(tags) == len(lines) and all("relay_errors" in p for p in tags.values()),
                  "нет подтверждения внешнего режима")
            if any("relay_spread" in p for p in tags.values()):
                modes = {p.get("relay_spread") for p in tags.values()}
                check(modes in ({0}, {1}, {2}), "сменился режим привязки ядер ретранслятора")
                placement = ("relay=1 reader=5 responder=7" if 2 in modes else
                             "relay=1,4,5 reader=4,5,6 responder=4,5,7" if 1 in modes else
                             "relay=1 reader=6 responder=7")
                if 2 in modes:
                    check("GFW scheduler WAL=4,7 ClickHouse_sender=4,7" in text.splitlines()
                          and all(p["rx_cpu"] == 5 for p in tags.values()),
                          "CPU 6 не освобождён от потоков ретранслятора и WAL")
                check(re.findall(r"^Placement external=1 (.*) collector=.+$", text, re.M) == [placement],
                      "не совпала привязка ядер ретранслятора")
                print("Привязка потоков Linux", placement)
            try:
                source_evidence(source, tags, source_native)
            except (ValueError, KeyError) as exc:
                # Still require WAL, ClickHouse and rule checks for all received IDs.
                errors.append(str(exc))
        elif source is not None:
            raise ValueError("протокол внешней ВМ не относится к этой серии")
        if reference is not None and (not native or "GFW HTTP evidence=" not in text):
            raise ValueError("для эталона требуется захват HTTP в собственном движке")
        if native:
            if "ClickHouse cores=4,5,7" in text or "Linux ClickHouse " in text:
                check(re.findall(r"^ClickHouse cores=(.*)$", text, re.M) == ["4,5,7"] and
                      re.findall(r"^Linux ClickHouse cpuset=(.*)$", text, re.M) == ["4-5,7"],
                      "не подтверждена маска CPU ClickHouse")
                print("Linux разрешил ClickHouse выполнять задачи на CPU 4, 5 и 7.")
                if "Linux ClickHouse shares=" in text:
                    weight = int(one(r"^Linux ClickHouse shares=128 weight=([1-9][0-9]?)$"))
                    print(f"Относительный вес группы ClickHouse в Linux {weight}.")
            if "verifier=" in text:
                check(re.findall(r"^GFW scheduler (.*)$", text, re.M) ==
                      ["WAL=4,5 ClickHouse_sender=4,5,7 verifier=1,4,7"] and
                      "Placement external=1 relay=1 reader=6 responder=7 collector=1,4,7" in text.splitlines()
                      and "Linux ClickHouse shares=128 " in text,
                      "не подтверждено разделение WAL и приёма")
                print("Linux ограничил запись WAL ядрами 4 и 5. Чтение ответов осталось на CPU 6.")
            extended = 0
            if "WAL grouping" in text:
                extended, wait = map(int, single(
                    r"^GFW WAL grouping target=32768 extend_min=8192 extended=(\d+) wait_us=(\d+)$", text))
                check("GFW requested WAL grouping" in text.splitlines() and
                      "GFW WAL backend=VPP encoding=Native upload=sendfile" in text.splitlines()
                      and (not extended or wait>=extended*160000), "не подтверждено накопление блоков WAL")
                print(f"Дополнительное ожидание WAL применено для {extended} блоков, "
                      f"всего на сбор блоков потрачено {wait/1e6:.3f} с.")
            native_tx_counters(text, lan, wan, passed)
            captured = "GFW HTTP evidence=" in text or "HTTP receipts " in text or "capture_loss=" in text
            tls = any(marker in text for marker in ("GFW TLS ", "test=tls ", "specials=11", "TLS receipts ", '"tls":'))
            acl_evidence(text, acl_extra, True, tls, profiles)
            host = '"http":' in text or 'GFW Host ' in text or bool(re.search(r"host_profile=[1-9]", text))
            pair = any(k in text for k in ("GFW pair ", "GFW shard ", "paired inspection "))
            check(not pair or (native and host and (not remote or paired_relay)
                               and ("GFW TX owner=" not in text or combined)),
                  "неподдерживаемая схема совместной обработки")
            check(not host or tls, "для HTTP Host нужен индекс TLS")
            check(not tls or captured, "нет парной проверки TLS и HTTP")
            if captured or re.search(r'^(?:GFW (?:MPM|IOC|regex|HTTP) |\{"active":)', text, re.M):
                catalogs = [json.loads(row) for row in re.findall(r'^\{"active":.*\}$',text,re.M)]
                if len(catalogs) != 1+tls+host+uri or "dns" not in catalogs[0]:
                    raise ValueError("нет однозначного состава индекса")
                counts = catalogs[0]
                inventory = re.findall(r"^GFW MPM .*", text, re.M)
                indexed, skipped, states, entries = map(int, one(
                    r"^GFW MPM literals=2 dns_shadow=(\d+) unsupported=(\d+) states=(\d+) ioc=(\d+) fallbacks=0$"))
                check(len(inventory) == 2 and inventory[0] == inventory[1] and entries == (5 if captured else 4) and
                      counts["active"] == indexed + skipped and counts["indexed"] == indexed and
                      counts["unsupported"] == skipped and 10000 <= indexed <= counts["dns"] <= counts["active"]
                      and states >= 3, "расхождение состава индекса")
                queries = totals["q"][0]
                files, objects = (3, 4) if captured else (1, 1)
                check(re.findall(r"^GFW DNS shadow .*", text, re.M) ==
                      ["GFW DNS shadow hits=4 multiple=2"], "не совпало число одновременных сигнатур DNS")
                check(re.findall(r"^GFW IOC .*", text, re.M) == [
                    f"GFW IOC dns={queries+2} candidates=2 sid=4000000101 domains=2 ip=1 files={files} objects={objects} incomplete=0 invalid=0"],
                    "не совпало покрытие DNS, IOC или проверка файла")
                if captured or "GFW HTTP completed=" in text:
                    summary = re.findall(r"^GFW HTTP completed=(\d+) chunked=(\d+) bytes=(\d+) "
                                         r"reordered=\d+ repeated=\d+ conflicts=0 pending=0$", text, re.M)
                    check(summary == ([("4","2","200704")] if captured else [("1","0","4096")]),
                          "не совпали счётчики сборки файлов")
                if captured:
                    extra = host_profile_evidence(text, l7_apps, l7_cache, l7_defaults) if profiles else 0
                    frames_tls = tls_evidence(text, catalogs, profiles) if tls else 0
                    version = host_evidence(text, catalogs, profiles, uri, merged) if host else 0
                    frames_http = http_evidence(text, reference, n-frames_tls-extra, queries, version)
                    if pair:
                        pair_evidence(text, wan, lan, deny, frames_tls+frames_http+extra)
                expr = re.findall(r"^GFW regex sid=(\d+) hits=(\d+) states=(\d+) classes=(\d+)$", text, re.M)
                check(len(expr) == 3 and len({(s, a) for _, _, s, a in expr}) == 1 and
                      [(int(sid), int(hits)) for sid, hits, _, _ in expr] ==
                      [(4000000102, queries), (4000000103, 2), (4000000104, 0)] and
                      all(2 <= int(s) <= 4096 and 1 <= int(a) <= 256 for _, _, s, a in expr),
                      "не совпали счётчики регулярных выражений")
                print(f"Теневой индекс DNS {indexed}, вне индекса {skipped}. Проверено запросов {queries+2}.")
            if "GFW WAL HugeTLB=" in text or "VPP HugeTLB resident=" in text:
                wal_kb = int(one(r"^GFW WAL HugeTLB=(\d+) KiB$"))
                resident = int(one(r"^VPP HugeTLB resident=(\d+) KiB$"))
                check(resident > wal_kb > 0 and not wal_kb % 2048 and not resident % 2048,
                      "нет подтверждения HugeTLB для буферов и журнала")
            check(deny == 9693 and tags and "congestion drop" not in text and
                  f"native checked input={n} deny={deny} egress={passed} ips_drop=2" in text.splitlines(),
                  "нет финальной проверки GFW или потеря при передаче NAT")
            check(f"tests={8+tls+profiles} failures=0" in text.splitlines() and f"ACL=10000 specials={10+tls+profiles}" in text,
                  "нет результатов проверки правил")
            for i, side in enumerate(("wan", "lan")):
                for j, sid in enumerate((1002001, 1002002)):
                    check(f"GFW shadow {side} sid {sid} action drop hits {int(i==j)}" in text.splitlines(),
                          f"не совпали срабатывания {side} SID {sid}")
            buffers = re.findall(r"^GFW buffer worker (\d+) queued 0 sent (\d+) acked (\d+) batches (\d+) high-water (\d+)$", text, re.M)
            formats = re.findall(r"^GFW WAL backend=VPP encoding=(RowBinary|Native) upload=sendfile$", text, re.M)
            direct = "GFW WAL backend=VPP " in text
            check(len(formats) == int(direct), "неизвестный или повторный формат WAL")
            snapshots = re.findall(r"^\s*native_wal_linux_test.go:\d+: GFW direct (.*)$", text, re.M)
            check(direct == bool(snapshots), "не совпадает режим прямой записи")
            if direct:
                if len(snapshots) != 1:
                    raise ValueError("нет итоговых счётчиков прямой записи")
                z = {k: number(v) for k, v in fields(snapshots[0]).items()}
                check(all(type(v) is int for v in z.values())
                      and all(z[k] == n for k in ("rows", "durable", "confirmed", "inserted"))
                      and z["lan"] == lan and z["denied"] == deny and z["send_bytes"] > 0
                      and z["calls"] >= z["blocks"] > 0 and extended <= z["blocks"]
                      and (not timeline or timeline["blocks"] == z["blocks"])
                      and not any(z[k] for k in ("flight", "retries", "recovered", "disk_errors", "lost")),
                      "расхождение прямой записи VPP")
                print(f"VPP записал {z['durable']} строк в WAL, подтвердил {z['confirmed']} в ClickHouse. "
                      f"Вызовов sendfile {z['calls']}, передано {z['send_bytes']} байт.")
                stored = z["send_bytes"]
                if re.search(r"GFW (?:requested )?WAL (?:LZ4|ZSTD)", text):
                    codec, count, size = single(r"^GFW WAL (LZ4|ZSTD) blocks=(\d+) stored_bytes=(\d+)$", text)
                    blocks, stored = int(count), int(size)
                    single(r"^GFW requested WAL (?:LZ4|ZSTD)$", text)
                    single(r"^GFW requested WAL "+codec+"$", text)
                    check(formats == ["Native"] and 0 < blocks <= z["blocks"]
                          and 0 < stored < z["send_bytes"], "не подтверждено сжатие WAL")
                    print(f"{codec} применён к {blocks} блокам. На диск передано {stored} байт данных "
                          f"без заголовков, {100*stored/z['send_bytes']:.2f}% от исходного объёма.")
                wal_allocation_evidence(text, z["blocks"], n, stored, wal_allocation)
                if "GFW WAL mapped" in text or "GFW WAL time" in text or uri:
                    size, encode, sync = map(int, one(
                        r"^GFW WAL mapped row_bytes=(\d+) encode_us=(\d+) sync_us=(\d+)$"))
                    freeze, upload, readback = map(int, one(
                        r"^GFW WAL time freeze_us=(\d+) insert_us=(\d+) verify_us=(\d+)$"))
                    check(size == z["send_bytes"] and 0 < encode + sync <= freeze and upload and readback,
                          "размер WAL и sendfile или времена этапов не совпадают")
                    if "GFW WAL prefault" in text:
                        reserved, prep, fallback = map(int, one(
                            r"^GFW WAL prefault bytes=(\d+) time_us=(\d+) fallback=(\d+)$"))
                        check(prep + encode + sync <= freeze and fallback <= z["blocks"],
                              "не согласуются времена подготовки страниц WAL")
                        print(f"Подготовлено {reserved} байт WAL за {prep/1e6:.3f} с, "
                              f"блоков с обычным выделением после отказа ядра {fallback}. "
                              f"Полная запись сегментов {freeze/1e6:.3f} с.")
                    print(f"{formats[0]} {size} байт. Суммарно по потокам в секундах "
                          f"кодирование {encode/1e6:.3f}, синхронизация {sync/1e6:.3f}, "
                          f"вставка {upload/1e6:.3f}, чтение {readback/1e6:.3f}.")
                    scale = z["blocks"] * 1000
                    print(f"Среднее время на блок без ожидания в очереди, мс. "
                          f"Запись WAL {freeze/scale:.3f}, INSERT {upload/scale:.3f}, "
                          f"контрольное чтение {readback/scale:.3f}.")
            if buffers or "native VPP buffer" in text or direct:
                check(len(re.findall(r"^GFW buffer worker ", text, re.M)) == 3 and
                      [x[0] for x in buffers] == ["0","1","2"] and
                      sum(int(x[1]) for x in buffers) == n and
                      all(x[1] == x[2] and int(x[3]) <= int(x[1]) <= int(x[3])*(65536 if direct else 256) for x in buffers),
                      "неполная выгрузка из буферов VPP")
                batches = sum(int(x[3]) for x in buffers)
                if direct:
                    check(batches == z["blocks"], "не совпало число блоков WAL")
                if batches:
                    print(f"VPP передал {batches} блоков, в среднем {n/batches:.1f} записи на блок")
        else:
            check(f"checked input={n} deny={deny} ips={passed} blocked=2 returned={passed-2}" in text.splitlines(),
                  "нет финальной проверки входа и IPS")
        if native and profiles and mixed_profiles(text) and direct:
            mixed_wal_evidence(text, trials, n, buffers)
        check(int(one(r"^Collector drained .*confirmed=(\d+)\b")) == n, "нет подтверждения выгрузки")
        for t in re.findall(r"^ClickHouse load_and_verify_s=([0-9.]+)$", text, re.M):
            print(f"Нагрузка и проверка ClickHouse заняли {t} с")
        wal = re.findall(r"^GFW WAL .*acked (\d+) pending 0 lost 0 uncertain 0 errors 0 ", text, re.M)
        check(wal and int(wal[-1]) == n, "нет чистого завершения WAL")
        if wal_stall or "GFW WAL test-stall " in text or "direct hold tag=" in text:
            if not (native and remote and decisions and ports is not None):
                raise ValueError("для задержки WAL требуются внешние порты и сверка решений")
            stall_evidence(text, tags, n)
        if profile or combined:
            check(native, "для профиля требуется собственный движок")
            runtime_profile(text, totals["q"][0], totals["r"][0])
        if measurements:
            telemetry(text, trials, passed-2, n, native, remote)
    except (KeyError, TypeError, ValueError, OverflowError) as e:
        errors.append(f"неполный или неверный лог, {e}")
    check(not re.search(r"^--- FAIL|^FAIL\b|\b(?:lost|failures|vpp_errors)=[1-9]|\b(?:overflow|fault|lost|uncertain|errors) [1-9]", text, re.M),
          "в логе есть сбой или переполнение")
    print("Разница отправки и журнала сама по себе не локализует потерю. "
          "Покрытие правил проверяется отдельно.")
    if errors:
        failed_delivery(source)
        print("НЕ ПРОЙДЕНО · " + " · ".join(dict.fromkeys(errors)))
        return 1
    if tags:
        print(f"Метки DNS и номера пакетов сверены с ClickHouse. Прогонов {len(tags)}, "
              f"запросов {q}, ответов {r}.")
    else:
        print("Сверка DNS суммарная. Без меток не подтверждена идентичность каждого пакета.")
    if hour:
        print("Агрегаты не подтверждают равномерность и отсутствие накопления очередей за час.")
    print("Часовой допуск не доказан" if hour else
          "Кратковременная сверка пройдена с учётом ожидания. Устойчивая скорость не подтверждена.")
    return 2 if hour else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--acl-extra", type=int, choices=[10000, 100000, 200000], default=0,
                        help="проверить дополнительные правила VPP на каждом направлении")
    parser.add_argument("--hour", action="store_true", help="проверить минимум для часового теста")
    parser.add_argument("--telemetry", action="store_true", help="проверить возврат IPS, RTT и секундные замеры")
    parser.add_argument("--profile", action="store_true", help="сверить show runtime с нагрузкой AF_PACKET")
    parser.add_argument("--windows", action="store_true", help="требовать секундные счётчики генератора")
    parser.add_argument("--l7-compare", action="store_true", help="требовать сверку выборки DNS с nDPI и ClickHouse")
    parser.add_argument("--l7-apps", choices=["services", "categories"], help="проверить смешанные группы L7 и их порядок")
    parser.add_argument("--l7-cache", action="store_true", help="проверить кэш L7 в обе стороны и смену политики")
    parser.add_argument("--l7-defaults", action="store_true", help="требовать сверку действий без группы, ECH и лимита пакетов")
    parser.add_argument("--decisions", action="store_true", help="требовать сверку решений каждого пакета с ревизией профилей L7")
    parser.add_argument("--uri", action="store_true", help="требовать сверку решений HTTP URI вместе с Host и журналом")
    parser.add_argument("--l7-hosts", action="store_true", help="требовать сверку групп HTTP Host и TLS SNI с Linux и ClickHouse")
    parser.add_argument("--wal-allocation", action="store_true", help="требовать подтверждения резерва WAL и fsync каталога")
    parser.add_argument("--wal-stall", action="store_true", help="проверить поступление в кольцо при задержке fdatasync и чтение того же диапазона")
    sources = parser.add_mutually_exclusive_group()
    sources.add_argument("--external-logs", type=Path, nargs=3, metavar=("SENDER", "RELAY", "EXIT"),
                         help="исходные протоколы одной ступени и коды завершения процессов")
    sources.add_argument("--source", type=Path, help="протокол внешней ВМ с метками тех же прогонов")
    parser.add_argument("--wal-disk", action="store_true", help="требовать хронологию блоков и отдельный каталог WAL на ext4")
    parser.add_argument("--wal-slots", type=int, choices=(16, 128), help="требовать указанную ёмкость WAL")
    parser.add_argument("--queue-history", action="store_true", help="проверить хронологию ожидания в RAM и WAL")
    parser.add_argument("--wal-volume", action="store_true", help="проверить резерв и отключение тома WAL")
    parser.add_argument("--db-layout", choices=DB_LAYOUTS, help="проверить настройки MergeTree, запись и слияния")
    parser.add_argument("--delivery", choices=("measure", "bounded", "adaptive"), help="сверить ожидание WAL и задержки всех записей")
    parser.add_argument("--dispatch", choices=("wan", "both"), help="проверить вывод через поток совместной проверки")
    parser.add_argument("--tx-ring", action="store_true", help="требовать подтверждения обоих счётчиков кольца TX")
    parser.add_argument("--source-native", action="store_true", help="требовать подтверждения sendmmsg и recvmmsg")
    parser.add_argument("--external-ports", type=Path, nargs=3, metavar=("ETH1", "ETH2", "EXIT"),
                        help="потребовать независимую сверку меток на обоих портах LAN")
    parser.add_argument("--feed-local", type=Path, help="журнал независимой сборки с GFW_LAB_FEED=local")
    parser.add_argument("--feed-zip", type=Path, help="проверенный архив Feed для сопоставления SHA-256")
    parser.add_argument("--reference", type=Path, help="протокол http-reference.py для того же захвата")
    args = parser.parse_args()
    try:
        engine = args.log.read_text()
        source = args.source.read_text() if args.source else None
        if args.external_logs:
            source = external_log(engine, *(path.read_text() for path in args.external_logs))
        if args.source_native and not args.external_ports:
            raise ValueError("для --source-native требуется сверка --external-ports")
        if args.external_ports and not args.external_logs:
            raise ValueError("для --external-ports нужны --external-logs того же прогона")
        ports = [path.read_text() for path in args.external_ports] if args.external_ports else None
        sys.exit(report(engine, args.hour, args.telemetry, args.windows, source,
                        args.reference.read_text() if args.reference else None, args.profile, args.l7_compare,
                        args.l7_hosts, args.l7_apps, args.l7_cache, args.l7_defaults, args.uri,
                        args.feed_local.read_text() if args.feed_local else None,
                        hashlib.sha256(args.feed_zip.read_bytes()).hexdigest() if args.feed_zip else None,
                        args.acl_extra, args.wal_allocation, args.decisions, ports, args.wal_stall, args.source_native,
                        args.dispatch, args.tx_ring, args.delivery, args.wal_disk, args.wal_volume, args.db_layout, args.queue_history, args.wal_slots))
    except (OSError, ValueError, KeyError) as exc:
        sys.exit(str(exc))
