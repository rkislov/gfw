"""Replay only the lab's own numbered UDP and TCP packets through the stock GFW worker."""
from collections import Counter
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

if os.getenv("GFW_AUDIT_LAB") != "isolated" or not __debug__:
    raise SystemExit("isolated qualification with assertions required")
frames = [json.loads(row) for row in Path(sys.argv[1]).read_text().splitlines()]
assert len(frames) == 526
entries = subprocess.check_output(
    ["vppctl", "-s", sys.argv[2], "show", "gfw", "ndpi", "samples"],
    text=True, timeout=5).splitlines()
entries = [x.split("|") for x in entries if x.startswith("sample ")]
assert len(entries) == len(frames), len(entries)
wire = bytearray()
flows = {}
for i, frame in enumerate(frames):
    ip = bytes.fromhex(frame["ip"])
    off = (ip[0] & 15) * 4
    assert ip[0] >> 4 == 4 and ip[9] in (6, 17) and len(ip) == int.from_bytes(ip[2:4], "big")
    src, dst, serial = struct.unpack_from("!HH4xH", ip, off)
    assert entries[i][0] == f"sample {i} {src} {dst} {serial}", (i, entries[i])
    key = (ip[9], *sorted(((ip[12:16], src), (ip[16:20], dst))))
    fid = flows.setdefault(key, len(flows) + 1)
    wire.extend(struct.pack("!QQH", fid, 100000 + i, len(ip)))
    wire.extend(ip)
assert len(flows) == 11
response = subprocess.check_output(
    [sys.executable, "-I", "-S", "-B", "/lab/classify.py"], input=wire, timeout=15
).decode().splitlines()
assert response[0] == "ready" and len(response) == len(frames) + 1
totals = Counter()
for i, line in enumerate(response[1:]):
    reference = line.split("\t")
    assert entries[i][1:] == reference, (i, entries[i], reference)
    totals[reference[1]] += 1
assert totals == {"DNS": 512, "Unknown": 7, "HTTP": 7}, totals
print("GFW nDPI comparison", len(entries), "packets", len(flows), "flows",
      dict(totals), "mismatches 0")
