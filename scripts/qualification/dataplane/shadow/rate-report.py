#!/usr/bin/env python3
"""Read one run-memif.sh log. Exit 0 for a reconciled short run, 1 on
failure or incomplete evidence, 2 if hourly aggregates pass but do not
establish a steady rate. No network or database access.
"""
import argparse
import re
import sys
from pathlib import Path

BITS = 1428 * 8  # rate.c counts IPv4 and UDP headers, not Ethernet.


def fields(line):
    pairs = re.findall(r"\b(\w+)=([^\s]+)", line)
    if len(dict(pairs)) != len(pairs):
        raise ValueError("повтор поля")
    return dict(pairs)


def number(value):
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", value):
        raise ValueError(f"некорректное значение {value!r}")
    return float(value) if "." in value else int(value)


def report(text, hour=False):
    errors = []

    def check(ok, detail):
        if not ok:
            errors.append(detail)

    def one(pattern):
        found = set(re.findall(pattern, text, re.M))
        if len(found) != 1:
            raise ValueError(f"нет однозначного подтверждения {pattern.split('(')[0]}")
        return found.pop()

    try:
        lines = re.findall(r"^mbps=.*$", text, re.M)
        if not lines:
            raise ValueError("генератор не выдал итогов")
        totals = dict(q=[0, 0], r=[0, 0])
        flows = set()
        for line in lines:
            p = {k: number(v) for k, v in fields(line).items() if not k.endswith("_by_flow")}
            rate, sec, plan = p["mbps"], p["seconds"], p["planned"]
            title = f"{rate}:{sec}"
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
        vpp, ch, lan, wan = map(int, one(r"direct committed VPP=(\d+) ClickHouse=(\d+) lan=(\d+) wan=(\d+) unique serials verified"))
        print(f"Весь аудит VPP={vpp} ClickHouse={ch} разница={vpp-ch}")
        check(vpp == ch == lan+wan and lan >= int(f["lan_logged"]) and wan >= int(f["wan_logged"]),
              "расхождение VPP и ClickHouse")
        n, left, right, passed, deny = map(int, one(r"direct reconciled (\d+) unique VPP IDs, lan=(\d+) wan=(\d+) egress=(\d+) deny=(\d+)"))
        check((n, left, right) == (ch, lan, wan) and passed + deny == n, "не совпали решения VPP")
        check(f"checked input={n} deny={deny} ips={passed} blocked=2 returned={passed-2}" in text.splitlines(),
              "нет финальной проверки входа и IPS")
        check(int(one(r"^Collector drained .*confirmed=(\d+)\b")) == n, "нет подтверждения выгрузки")
        for t in re.findall(r"^ClickHouse load_and_verify_s=([0-9.]+)$", text, re.M):
            print(f"Нагрузка и проверка ClickHouse заняли {t} с")
        wal = re.findall(r"^GFW WAL .*acked (\d+) pending 0 lost 0 uncertain 0 errors 0 ", text, re.M)
        check(wal and int(wal[-1]) == n, "нет чистого завершения WAL")
    except (KeyError, ValueError, OverflowError) as e:
        errors.append(f"неполный или неверный лог, {e}")
    check(not re.search(r"^--- FAIL|^FAIL\b|\b(?:lost|failures|vpp_errors)=[1-9]|\b(?:overflow|fault|lost|uncertain|errors) [1-9]", text, re.M),
          "в логе есть сбой или переполнение")
    print("Сверка DNS суммарная. Разница отправки и журнала сама по себе не локализует потерю. "
          "Покрытие ACL, сигнатур и nDPI проверяется отдельно.")
    if hour:
        print("Агрегаты не подтверждают равномерность и отсутствие накопления очередей за час. "
              "При повторении 16-битных DNS ID нужна независимая сверка пакетов.")
    if errors:
        print("НЕ ПРОЙДЕНО · " + " · ".join(dict.fromkeys(errors)))
        return 1
    print("Часовой допуск не доказан" if hour else
          "Кратковременная сверка пройдена с учётом ожидания. Устойчивая скорость не подтверждена.")
    return 2 if hour else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--hour", action="store_true", help="проверить минимум для часового теста")
    args = parser.parse_args()
    try:
        sys.exit(report(args.log.read_text(), args.hour))
    except (OSError, UnicodeError) as exc:
        sys.exit(str(exc))
