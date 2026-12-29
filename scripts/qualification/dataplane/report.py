"""Summarise successful audit-compare.sh logs, checking both directions."""
import ast
from pathlib import Path
import re
import sys


def row(root, size, mode):
    path = root / f"{mode}{size}.log"
    log = path.read_text()

    def match(pattern):
        found = re.findall(pattern, log, re.M)
        if len(found) != 1:
            raise ValueError(f"{path}: missing or ambiguous {pattern}")
        return found[0]

    match(r"^--- PASS: TestInlineAudit ")
    match(r"^verified Linux deny rules 2000$")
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
        r"audit \{(?:RingFrames:\d+ RingRows:\d+ )?(?:Rebinds:\d+ WorkerDetails:map\[[^\]]*\] )?VPPDenied:\d+ Workers:map\[[^\]]*\] VPPEgress:\d+ VPPErrors:0 Original:(\d+) Reply:(\d+) Batches:[1-9]\d* Ready:true Committed:(\d+) Rejected:0 Errors:0 KernelDrops:0}"))
    ch = ast.literal_eval(match(r"^ClickHouse (\{.*\})$"))
    if ("AssertionError" in log or "FAIL:" in log or original + reply != total or
            ch["packet", "original", "", "observed"] != original or
            ch["packet", "reply", "", "observed"] != reply):
        raise ValueError(f"{path}: audit mismatch")
    return (size, mode, original, reply, total, elapsed)


def main():
    rows = [row(Path(sys.argv[1]), size, mode)
            for size in (2000, 10000, 50000, 100000) for mode in ("linux", "vpp", "dpdk")]
    print("| Правил | Путь | Прямые | Ответные | В ClickHouse | Время UDP, с |")
    print("|---:|:---|---:|---:|---:|---:|")
    for record in rows:
        print("| " + " | ".join(map(str, record)) + " |")
    print()
    print("Всего проверено %d записей packet. Прямых %d, ответных %d." %
          (sum(r[4] for r in rows), sum(r[2] for r in rows), sum(r[3] for r in rows)))


if __name__ == "__main__":
    main()
