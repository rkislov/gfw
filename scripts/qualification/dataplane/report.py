"""Summarise successful audit-compare.sh logs, checking both directions."""
import ast
from pathlib import Path
import re
import sys


def row(root, size, mode, strict=True):
    path = root / f"{mode}{size}.log"
    log = path.read_text()

    def match(pattern):
        found = re.findall(pattern, log, re.M)
        if len(found) != 1:
            raise ValueError(f"{path}: missing or ambiguous {pattern}")
        return found[0]

    match(r"^--- PASS: TestInlineAudit ")
    match(r"^verified Linux deny rules %d$" % {5000: 5000, 20000: 5000, 10000: 9996, 50000: 9996, 100000: 9996}.get(size, 2000))
    match(r"NFLOG \d+, lost 0, invalid 0, overflow 0")
    if mode == "linux":
        match(r"replayed 20000 events, resumed transit")
    else:
        match(r"^GFW audit enabled")
        match(r"^VPP egress ")
    match(r"^ACL receiver %d expected %d mismatch \[\]" % ((size-1)//32, (size-1)//32))
    drops = size - 1 - (size - 1) // 32
    match(f"^ACL drops {drops} expected {drops}$")
    match(r"^ACL coverage .*'ports': %d, 'wrong': 0}" % (size-1))
    elapsed = match(r"^echoes 20000 elapsed_s ([0-9.]+)")
    original, reply, total = map(int, match(
        r"audit \{(?:Hooks:<nil> )?(?:QueueSeen:\d+ QueueBreaks:0 QueueLast:\d+ GSO:\d+ )?(?:Reloadable:(?:true|false) Reloads:\d+ )?(?:RingFrames:\d+ RingRows:\d+ )?(?:Rebinds:\d+ WorkerDetails:map\[[^\]]*\] )?VPPDenied:\d+ Workers:map\[[^\]]*\] VPPEgress:\d+ VPPErrors:0 Original:(\d+) Reply:(\d+) Batches:[1-9]\d* Ready:true Committed:(\d+) Rejected:0 Errors:0 KernelDrops:0}"))
    if "QueueSeen:" in log:
        expected = (total, 1, 0, original, reply)
        observed = tuple(map(int, match(r"NFQUEUE IDs (\d+) offsets (\d+) breaks (\d+), pairs (\d+) \+ (\d+)")))
        if int(match(r"audit \{(?:Hooks:<nil> )?QueueSeen:(\d+) ")) != total or observed != expected:
            raise ValueError(f"{path}: inconsistent queue IDs or paired directions")
    ch = ast.literal_eval(match(r"^ClickHouse (\{.*\})$"))
    if ("AssertionError" in log or "FAIL:" in log or original + reply != total or
            ch["packet", "original", "", "observed"] != original or
            ch["packet", "reply", "", "observed"] != reply):
        raise ValueError(f"{path}: audit mismatch")
    if strict:
        # Never accept a report where Linux and ClickHouse agree only
        # because a packet went missing before the FORWARD hook.
        sources = [ast.literal_eval(match(r"^" + proto + r" at origin (\{.*\})$"))
                   for proto in ("UDP", "TCP")]
        if (sum(src["lan"] for src in sources) != original or
                sum(src["wan"] for src in sources) != reply):
            raise ValueError(f"{path}: packet gap between origin and FORWARD")
        available = int(match(r"nDPI [^ ]+ catalog (\d+)$"))
        enabled = int(match(r"nDPI policy includes (\d+) applications in \d+ groups$"))
        if available != enabled or enabled < 200:
            raise ValueError(f"{path}: incomplete detector catalog")
        match(r"^L7 trigger tickets .*'bad': 0}")
        if mode == "linux":
            match(r"^--- PASS: TestLiveHandoff ")
            match(r"reloads=3 rows=2400 original=1200 reply=1200 ")
        if mode == "dpdk":
            rings = re.findall(r"ring-size (\d+) int-fd", log)
            if len(rings) < 8 or set(rings) != {"16384"}:
                raise ValueError(f"{path}: unexpected memif capacity")
        match(r"^Per-packet path .*'witnesses': 40000, 'unique_packets': 40000, 'bad': 0}")
        match(r"^DNS coverage .*'flows': 20000, 'packets': 20000, 'bad': 0}")
        match(r"^Firewall tuple mismatches .*'mismatches': 0}")
    exact, tickets, ambiguous = "—", "—", "—"
    if " paths {" in log or strict:
        fields = dict(re.findall(r"(\w+):(\d+)", match(r" paths \{([^}]+)}")))
        exact, ambiguous = int(fields["KernelPairs"]), int(fields["Ambiguous"])
        tickets = int(fields["TicketPairs"])
        if (exact != total or tickets != total or ambiguous or int(fields["Packets"]) != total or
                int(fields["Rules"]) != total or int(fields["RuleDeficit"]) or int(fields["RuleSurplus"]) or
                int(fields.get("VPPConflicts", 0)) or int(fields.get("InvalidRules", 0))):
            raise ValueError(f"{path}: unmatched packet or firewall verdict")
    before, after = map(int, match(r"^FORWARD before and after queue (\d+) (\d+)$"))
    if before != total or after != total:
        raise ValueError(f"{path}: inconsistent FORWARD counters")
    return (size, mode, original, reply, total, exact, tickets, ambiguous, elapsed)


def main():
    matrix = sys.argv[2:] == ["--udp"]
    sizes = (2000, 10000, 50000, 100000) if matrix else [int(arg) for arg in sys.argv[2:]] or (2000, 10000, 50000, 100000)
    rows = [row(Path(sys.argv[1]), size, mode, strict=not matrix)
            for size in sizes for mode in ("linux", "vpp", "dpdk")]
    print("| Правил | Путь | Прямые | Ответные | В ClickHouse | Точные пары | По номеру | Неоднозначно | Время UDP, с |")
    print("|---:|:---|---:|---:|---:|---:|---:|---:|---:|")
    for record in rows:
        print("| " + " | ".join(map(str, record)) + " |")
    print()
    print("Всего проверено %d записей packet. Прямых %d, ответных %d." %
          (sum(r[4] for r in rows), sum(r[2] for r in rows), sum(r[3] for r in rows)))


if __name__ == "__main__":
    main()
