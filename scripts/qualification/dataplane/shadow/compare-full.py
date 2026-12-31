#!/usr/bin/env python3
"""Compare saved receipt files after independent runs of the full UDP fixture."""
from collections import Counter
import json
from pathlib import Path
import sys


def verify(lines):
    rows = {}
    events = set()
    for line in lines:
        row = json.loads(line)
        pid, eid = row["packet_id"], row.pop("event_id")
        if type(pid) is not int or pid in rows or not eid or eid in events:
            raise ValueError(f"duplicate or invalid packet/event {pid}")
        if row["shadow_hits"] != row["ips_hits"]:
            raise ValueError(f"SID mismatch on {pid}")
        if row["forwarded"] is not (row["reason"] in ("pass", "ips_alert")):
            raise ValueError(f"output mismatch on {pid}")
        rows[pid] = row
        events.add(eid)
    if set(rows) != set(range(1, 10207)) or len({r["policy"] for r in rows.values()}) != 1:
        raise ValueError("incomplete or mixed-policy run")
    expected = {"acl_drop": 9998, "ips_block": 69, "ips_alert": 62, "pass": 77}
    if Counter(r["reason"] for r in rows.values()) != expected:
        raise ValueError("unexpected distribution of decisions")
    for side, matches, count in [("wan", 67, 5104), ("lan", 65, 5102)]:
        leg = [r for r in rows.values() if r["direction"] == side]
        hits = Counter(sid for r in leg for sid in r["ips_hits"])
        if (len(leg), len({r["acl_rule"] for r in leg}), len(hits), sum(hits.values())) != (count, 5000, 64, matches):
            raise ValueError(f"incomplete {side} coverage")
    return rows


def main(paths):
    if len(paths) < 2:
        raise SystemExit("usage: compare-full.py trial-*/sync/receipts.jsonl")
    reference = None
    for path in paths:
        with Path(path).open("rb") as f:
            rows = verify(f)
        if reference is None:
            reference = rows
        elif rows != reference:
            pid = next(p for p in rows if rows[p] != reference[p])
            raise ValueError(f"receipt changed for packet {pid} in {path}")
        print(f"PASS {path}: {len(rows)} unique packets, 5000 ACLs and 64 SIDs per direction")
    print(f"PASS {len(paths)} identical runs excluding event_id")


if __name__ == "__main__":
    main(sys.argv[1:])
