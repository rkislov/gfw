#!/usr/bin/env python3
"""Isolated AF_PACKET + VPP test with a real GFW collector and empty ClickHouse."""
from collections import Counter
import hashlib
import http.client
import json
import os
from pathlib import Path
import runpy
import socket
import struct
import subprocess
import sys
import time

base = Path("/run/gfw-fast")
pc = runpy.run_path(str(Path(__file__).with_name("shadow-pcap.py")))


def ctl(*words):
    return subprocess.check_output(["vppctl", "-s", str(base / "cli.sock"), *words],
                                   timeout=5, text=True).strip()


def require(actual, expected):
    if actual != expected:
        raise SystemExit(f"expected {expected!r}, received {actual!r}")


def snapshot():
    return ctl("show", "gfw", "shadow").splitlines()


def journal():
    conn = http.client.HTTPConnection("127.0.0.1", 8123, timeout=5)
    try:
        conn.request("POST", "/", b"SELECT event_id,direction,src,dst,sport,dport,bytes,packets,"
                     b"action,rule FROM gfw_traffic_v1 WHERE kind='vpp' FORMAT JSONCompact")
        response = conn.getresponse()
        data = response.read()
        if response.status != 200:
            raise SystemExit(data[:512])
        return json.loads(data)["data"]
    finally:
        conn.close()


def setup():
    require({i for _, i in socket.if_nameindex()}, {"lo"})
    require(journal(), [])
    for port in ("lan", "wan"):
        dev, peer = port + "p", port + "peer"
        subprocess.run(["ip", "link", "add", dev, "type", "veth", "peer", "name", peer], check=True)
        for link in (dev, peer):
            subprocess.run(["ip", "link", "set", link, "addrgenmode", "none"], check=True)
            subprocess.run(["ip", "link", "set", link, "promisc", "on", "up"], check=True)
        require(ctl("create", "host-interface", "name", dev, "v2", "rx-size", "2048",
                    "rx-per-block", "8192", "qdisc-bypass-disable"), "host-" + dev)
        host = "host-" + dev
        require(ctl("set", "interface", "rx-placement", host, "queue", "0", "worker",
                    "0" if port == "lan" else "1"), "")
        acl = bytearray(b"GFW1" + struct.pack("!I", 2))
        for permit, dport, name in ((0, 9999, b"deny"), (1, 0, b"allow")):
            row = bytearray(104)
            struct.pack_into("!6BH", row, 0, 4, 17, 0, 0, permit, 0, dport)
            row[40:40+len(name)] = name
            acl.extend(row)
        (base / ("policy-" + port)).write_bytes(acl)

    for src, dst in (("host-lanp", "host-wanp"), ("host-wanp", "host-lanp")):
        require(ctl("set", "interface", "l2", "xconnect", src, dst), "")
    require(ctl("gfw", "audit", "host-wanp", "host-lanp"), "GFW audit enabled")
    for p in ("wan", "lan"):
        require(ctl("gfw", "policy", p), f"GFW policy {p} 2")
    require(snapshot(), ["GFW shadow inactive"])
    policy = base / "policy-shadow"
    blob = pc["execute"](["/stage/linux-compiler"], pc["RULES"])
    policy.write_bytes(blob[:-1])
    if "invalid GFS1" not in ctl("gfw", "shadow-load"):
        raise SystemExit("truncated policy accepted")
    policy.write_bytes(blob)
    policy.chmod(0o644)
    if "invalid GFS1" not in ctl("gfw", "shadow-load"):
        raise SystemExit("non-private policy accepted")
    policy.chmod(0o600)
    require(snapshot(), ["GFW shadow inactive"])
    header = "GFW shadow observation only rules 2 sha256 " + hashlib.sha256(blob).hexdigest()
    require(ctl("gfw", "shadow-load").splitlines()[0], header)
    if "load shadow once" not in ctl("gfw", "shadow-load"):
        raise SystemExit("policy replacement accepted")
    require(ctl("gfw", "wal-async"), "GFW WAL async")
    for dev in ("host-wanp", "host-lanp"):
        require(ctl("set", "interface", "state", dev, "up"), "")
    return header


def run(header):
    # Reuse the exact differential corpus. Add two packets that the ACL
    # must block before shadow matching, one on each leg.
    cases = pc["CASES"] + ((False, 9003, 9999, b"return-deny", ()),
                           (True, 9003, 9999, b"return-deny", ()))
    packets = pc["capture"](base / "test.pcap", cases)
    peers = []
    for name in ("lanpeer", "wanpeer"):
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
        s.bind((name, 0))
        s.settimeout(2)
        peers.append(s)
    expected, counters = Counter(), Counter()
    if os.environ.get("GFW_SHADOW_RECOVER") == "1":
        Path("/sync/pause").touch(exist_ok=False)
        for _ in range(150):
            if Path("/sync/paused").is_file():
                break
            time.sleep(0.1)
        else:
            raise SystemExit("isolated ClickHouse was not paused")
    for packet, (rev, sport, dport, _, sids) in zip(packets, cases, strict=True):
        deny = dport == 9999
        leg = "lan" if rev else "wan"
        left, right = pc["LAN_MAC"], pc["WAN_MAC"]
        eth = ((left+right if rev else right+left) + b"\x08\x00" + packet).ljust(60, b"\0")
        require(peers[rev].send(eth), len(eth))
        if not deny:
            require(peers[not rev].recv(2048), eth)
            counters[leg] += 1
            counters[leg, "drops"] += int(bool(sids))
            for sid in sids:
                counters[leg, sid] += 1
        expected[(leg, socket.inet_ntoa(packet[12:16]), socket.inet_ntoa(packet[16:20]),
                  sport, dport, len(packet), 1, "drop" if deny else "egress",
                  "deny" if deny else "allow")] += 1
        expected_lines = [header]
        for side in ("wan", "lan"):
            expected_lines.append(f"GFW shadow {side} checked {counters[side]} skipped 0 "
                                  f"would-drop {counters[side, 'drops']}")
            for sid in (pc["REQUEST"], pc["RETURN"]):
                expected_lines.append(f"GFW shadow {side} sid {sid} action drop hits {counters[side, sid]}")
        require(snapshot(), expected_lines)
    for s in peers:
        s.settimeout(0.25)
        try:
            s.recv(2048)
        except socket.timeout:
            continue
        raise SystemExit("unexpected output packet")
    for _ in range(100):
        wal = ctl("show", "gfw", "wal", "stats")
        if f"acked {len(cases)} pending 0 lost 0 uncertain 0 errors 0 " in wal:
            break
        time.sleep(0.1)
    else:
        raise SystemExit(wal)
    print(*snapshot(), wal, sep="\n")
    if os.environ.get("GFW_SHADOW_RECOVER") == "1":
        for _ in range(100):
            status = json.loads((base / "collector.json").read_text())
            if status["async"]["vpp_saved"] == len(cases) and status["async"]["queued"] == 0:
                break
            time.sleep(0.1)
        else:
            raise SystemExit("journal has not reached disk")
        require(status["confirmed"], 0)
        require(status["lost"] + status["async"]["lost"], 0)
        Path("/sync/expected").write_text(json.dumps(list(expected.elements())))
        print(f"PASS before restart WAL saved={len(cases)} ClickHouse confirmed=0")
    else:
        verify(expected)


def verify(expected):
    n = sum(expected.values())
    for _ in range(100):
        rows = journal()
        if len(rows) >= n:
            break
        time.sleep(0.2)
    require(len({r[0] for r in rows}), n)
    actual = Counter((leg, src, dst, sp, dp, int(length), int(count), action, rule)
                     for _, leg, src, dst, sp, dp, length, count, action, rule in rows)
    require(actual, expected)
    print(f"PASS VPP forwarded={n-2} ACL-drops=2 ClickHouse unique={len(rows)}")


if __name__ == "__main__":
    require(os.environ.get("GFW_AUDIT_LAB"), "isolated")
    require(os.environ.get("GFW_SHADOW_TEST"), "private-container")
    os.umask(0o077)
    if sys.argv[1:] == ["replay"]:
        require({i for _, i in socket.if_nameindex()}, {"lo"})
        expected = Counter(map(tuple, json.loads(Path("/sync/expected").read_text())))
        status = json.loads((base / "collector.json").read_text())
        require(status["recovered"], sum(expected.values()))
        require(status["confirmed"], status["recovered"])
        require(status["queued"] + status["lost"] + status["async"]["queued"], 0)
        verify(expected)
    else:
        run(setup())
