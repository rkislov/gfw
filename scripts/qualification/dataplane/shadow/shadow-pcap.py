#!/usr/bin/env python3
"""Compare GFS1 and offline Suricata with explicit UDP packet expectations."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import subprocess
import tempfile


# Exactly the two standalone markers in ndpi/vpp-memif.sh. Keep this file
# usable when copied to a machine without the rest of the repository.
RULES = b'''drop udp any any -> any 9002 (msg:"GFW marker"; content:"audit-deny"; sid:1002001; rev:1;)
drop udp any 9003 -> any any (msg:"GFW return"; content:"return-deny"; sid:1002002; rev:1;)
'''
REQUEST, RETURN = 1002001, 1002002
LAN = bytes((192, 0, 2, 2))
WAN = bytes((198, 51, 100, 2))
LAN_MAC = bytes.fromhex("020000000102")
WAN_MAC = bytes.fromhex("020000000202")

# Reverse direction, sport, dport, payload, expected SIDs in rule order.
# Expectations are literals, independent of the compiler and either matcher.
CASES = (
    (False, 8052, 9002, b"audit-deny", (REQUEST,)),
    (True, 9002, 8052, b"audit-deny", ()),
    (False, 8054, 9003, b"return-test", ()),
    (True, 9003, 8054, b"return-deny", (RETURN,)),
    (False, 8055, 9003, b"return-deny", ()),
    (True, 9003, 8056, b"audit-deny", ()),
    (False, 8057, 9002, b"return-deny", ()),
    (True, 8058, 9002, b"\x00\xffaudit-deny\x00", (REQUEST,)),
    (False, 9003, 8059, b"xxreturn-deny", (RETURN,)),
    (False, 8060, 9002, b"Audit-deny", ()),
    (True, 9003, 8061, b"return-DENY", ()),
    (True, 9003, 8062, b"return-den", ()),
    (False, 8063, 9002, b"", ()),
    (False, 8064, 9002, b"audit-deny audit-deny", (REQUEST,)),
    (True, 9003, 8065, b"return-deny\x00return-deny", (RETURN,)),
    (False, 9003, 9002, b"return-deny audit-deny", (REQUEST, RETURN)),
    (True, 8066, 8067, b"audit-deny return-deny", ()),
)


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(v for v, in struct.iter_unpack("!H", data))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return total ^ 65535


def capture(path, cases=CASES, *, first_id=1):
    packets = []
    with path.open("wb") as out:
        out.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, (reverse, sport, dport, body, _) in enumerate(cases, first_id):
            src, dst = (WAN, LAN) if reverse else (LAN, WAN)
            macs = LAN_MAC + WAN_MAC if reverse else WAN_MAC + LAN_MAC
            length = 8 + len(body)
            udp = struct.pack("!HHHH", sport, dport, length, 0)
            pseudo = struct.pack("!4s4sBBH", src, dst, 0, 17, length)
            check = checksum(pseudo + udp + body) or 65535
            udp = udp[:6] + struct.pack("!H", check) + body
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + length, i, 0x4000, 64, 17, 0, src, dst)
            ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
            packets.append(ip + udp)
            frame = (macs + b"\x08\x00" + packets[-1]).ljust(60, b"\0")
            out.write(struct.pack("<IIII", 1700000000, i * 1000, len(frame), len(frame)))
            out.write(frame)
    return packets


def execute(args, data=b""):
    result = subprocess.run(args, input=data, capture_output=True, timeout=60)
    if result.returncode:
        message = (result.stdout + result.stderr)[-2048:].decode(errors="replace")
        raise SystemExit(f"{args[0]} exited {result.returncode}\n{message}")
    return result.stdout


def check_runner(compiler, runner, base, packets):
    image = execute([compiler], RULES)
    if len(image) != 8 + 2 * 80 or image[:8] != struct.pack("!4sI", b"GFS1", 2):
        raise SystemExit("Expected a complete two-rule GFS1 image")
    binary = base / "RULES.gfs"
    binary.write_bytes(image)
    data = b"".join(p.hex().encode("ascii") + b"\n" for p in packets)
    lines = execute([runner, binary], data).splitlines()
    if len(lines) != len(CASES):
        raise SystemExit(f"Runner returned {len(lines)} lines for {len(CASES)} packets")
    for i, (got, case) in enumerate(zip(lines, CASES), 1):
        expected = (",".join(map(str, case[-1])) or "0").encode("ascii")
        if got != expected:
            raise SystemExit(f"Runner pcap_cnt={i} expected={expected!r} got={got!r}")


def check_suricata(program, base, pcap):
    rules = base / "markers.rules"
    rules.write_bytes(RULES)
    config = base / "offline.yaml"
    config.write_text("""%YAML 1.1
---
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert
""", encoding="ascii")
    execute([program, "-c", config, "-r", pcap, "--runmode", "single",
             "--init-errors-fatal", "-S", rules, "-l", base])
    expected = Counter((i, sid) for i, case in enumerate(CASES, 1) for sid in case[-1])
    got = Counter()
    with (base / "eve.json").open(encoding="utf-8") as events:
        for line in events:
            event = json.loads(line)
            if event["event_type"] == "alert":
                got[event["pcap_cnt"], event["alert"]["signature_id"]] += 1
    if got != expected:
        raise SystemExit(f"Suricata (pcap_cnt, sid) missing={expected - got} extra={got - expected}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True, help="shadowcompile executable")
    parser.add_argument("--runner", required=True, help="GFS1 classifier executable")
    parser.add_argument("--suricata", default="suricata", help="Suricata executable")
    parser.add_argument("--no-suricata", action="store_true", help="Only check the GFS1 classifier")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="gfw-shadow-") as directory:
        base = Path(directory)
        pcap = base / "udp.pcap"
        packets = capture(pcap)
        check_runner(args.compiler, args.runner, base, packets)
        if not args.no_suricata:
            check_suricata(args.suricata, base, pcap)
    hits = sum(len(case[-1]) for case in CASES)
    clean = sum(not case[-1] for case in CASES)
    print(f"PASS GFS1 packets={len(CASES)} alerts={hits} clean={clean} "
          f"Suricata={'skipped' if args.no_suricata else 'matched'}")


if __name__ == "__main__":
    main()
