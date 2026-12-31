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


def setup(inline_rules=None, hs=False, full=False):
    require({i for _, i in socket.if_nameindex()}, {"lo"})
    require(journal(), [])
    inline = inline_rules is not None
    ports = [("lanp", "lanpeer", "0"), ("wanp", "wanpeer", "1")]
    if inline:
        # Two extra veth pairs terminate in the real inline IPS. Audit the
        # output to IPS exactly once, never the loop from IPS to the peers.
        ports += [("towan", "ipsleft", "0"), ("tolan", "ipsright", "1")]
    for dev, peer, worker in ports:
        subprocess.run(["ip", "link", "add", dev, "type", "veth", "peer", "name", peer], check=True)
        for link in (dev, peer):
            subprocess.run(["ip", "link", "set", link, "addrgenmode", "none"], check=True)
            subprocess.run(["ip", "link", "set", link, "promisc", "on", "up"], check=True)
        require(ctl("create", "host-interface", "name", dev, "v2", "rx-size", "2048",
                    "rx-per-block", "8192", "qdisc-bypass-disable"), "host-" + dev)
        host = "host-" + dev
        require(ctl("set", "interface", "rx-placement", host, "queue", "0", "worker", worker), "")
    tcp_only = os.environ.get("GFW_SHADOW_PROFILE") == "tcp"
    mixed = os.environ.get("GFW_SHADOW_PROFILE") == "mixed"
    for port in ("lan", "wan"):
        rules = [(0, 9999, b"deny")]
        if full:
            rules.extend((0, port_id, f"{port}deny{port_id}".encode()) for port_id in range(30000, 34998))
        rules.append((1, 0, b"allow"))
        if mixed:
            # One logical permit, two transports with the same L7 binding.
            rules.append((1, 0, b"allow"))
        acl = bytearray(b"GFW1" + struct.pack("!I", len(rules)))
        for j, (permit, dport, name) in enumerate(rules):
            row = bytearray(104)
            proto = 6 if tcp_only or (mixed and j == len(rules)-1) else 17
            struct.pack_into("!6BH", row, 0, 4, proto, 0, 0, permit, 0, dport)
            row[40:40+len(name)] = name
            acl.extend(row)
        (base / ("policy-" + port)).write_bytes(acl)

    pairs = [("host-lanp", "host-towan"), ("host-wanp", "host-tolan")] if inline else [
        ("host-lanp", "host-wanp")]
    for a, b in pairs:
        for src, dst in ((a, b), (b, a)):
            require(ctl("set", "interface", "l2", "xconnect", src, dst), "")
    outputs = ("host-towan", "host-tolan") if inline else ("host-wanp", "host-lanp")
    require(ctl("gfw", "audit", *outputs), "GFW audit enabled")
    for p in ("wan", "lan"):
        require(ctl("gfw", "policy", p), f"GFW policy {p} {len(rules)}")
    if full:
        # Bind the actual nDPI classifier to the wildcard permit on each
        # output. DNS selects group 1. Unknown applications are logged.
        l7 = b"GFWL7001\x00\x02" + b"".join(
            bytes((side, 2, 1)) + b"\x05allow\x01\x03DNS\x00\x01\x03DNS\x00\x00"
            for side in (0, 1))
        (base / "policy-l7").write_bytes(l7)
        require(ctl("gfw", "l7-load"), "GFW L7 " + hashlib.sha256(l7).hexdigest())
    require(snapshot(), ["GFW shadow inactive"])
    policy = base / "policy-shadow"
    blob = pc["execute"](["/stage/linux-compiler"], inline_rules if inline else pc["RULES"])
    policy.write_bytes(blob[:-1])
    if "invalid GFS1" not in ctl("gfw", "shadow-load"):
        raise SystemExit("truncated policy accepted")
    policy.write_bytes(blob)
    policy.chmod(0o644)
    if "invalid GFS1" not in ctl("gfw", "shadow-load"):
        raise SystemExit("non-private policy accepted")
    policy.chmod(0o600)
    require(snapshot(), ["GFW shadow inactive"])
    count = struct.unpack_from("!I", blob, 4)[0]
    header = f"GFW shadow observation only rules {count} sha256 " + hashlib.sha256(blob).hexdigest()
    options = (["hs"] if hs else []) + (["capture"] if inline else [])
    require(ctl("gfw", "shadow-load", *options).splitlines()[0], header)
    if "load shadow once" not in ctl("gfw", "shadow-load"):
        raise SystemExit("policy replacement accepted")
    require(ctl("gfw", "wal-async"), "GFW WAL async")
    for dev, _, _ in ports:
        require(ctl("set", "interface", "state", "host-" + dev, "up"), "")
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
