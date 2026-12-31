#!/usr/bin/env python3
"""Compare packet-level shadow predictions, actual inline IPS and GFW journal."""
import base64
from collections import Counter
import gzip
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import runpy
import select
import signal
import socket
import struct
import subprocess
import sys
import time

here = Path(__file__).resolve().parent
live = runpy.run_path(str(here / "shadow-live.py"))
identify = runpy.run_path(str(here / "trace.py"))["identify"]
reconcile = runpy.run_path(str(here / "receipts.py"))["reconcile"]
pc, base, ctl, require = (live[k] for k in ("pc", "base", "ctl", "require"))
NOTICE = 1002003
SIDS = (pc["REQUEST"], pc["RETURN"], NOTICE)
RULES = pc["RULES"] + b'alert udp any any -> any any (msg:"GFW notice"; content:"notify"; sid:1002003; rev:1;)\n'
# Distinct IPv4 IDs are essential. Reuse an identical tuple and length with
# alternating decisions, so matching by tuple, size or query order cannot pass.
CASES = pc["CASES"] + (
    (False, 9700, 9800, b"notify", (NOTICE,)),
    (False, 9700, 9800, b"normal", ()),
    (True, 9800, 9700, b"notify", (NOTICE,)),
    (True, 9800, 9700, b"normal", ()),
    (False, 9003, 9999, b"return-deny", ()),
    (True, 9003, 9999, b"return-deny", ()),
)
SYNC = Path("/sync")
ENGINE = os.environ.get("GFW_SHADOW_ENGINE", "hs")
PROFILE = os.environ.get("GFW_SHADOW_PROFILE", "markers")
FULL = PROFILE in ("full", "mixed")
TCP = PROFILE in ("tcp", "mixed")


def expand():
    # Positive in both directions plus a close miss. Use distinct UDP flows
    # for the extra rules so another flow's drop cannot mask an observation.
    rules, ids, cases = RULES, list(SIDS), list(CASES)
    if PROFILE == "mixed" or os.environ.get("GFW_SHADOW_RULES") == "64":
        for i in range(41 if PROFILE == "mixed" else 61):
            sid = 1002100 + i
            action = "alert" if i % 2 else "drop"
            port = 12000 + i
            data = f"GFW{sid:07d}-literal"
            rules += (f'{action} udp any any -> any {port} (msg:"GFW {sid}"; '
                      f'content:"{data}"; sid:{sid}; rev:1;)\n').encode()
            ids.append(sid)
            for rev in (False, True):
                cases.append((rev, port+1000, port, data.encode(), (sid,)))
            cases.append((bool(i % 2), port+2000, port, (data[:-1]+"0").encode(), ()))
    if FULL:
        for typ, value in ((1, b"\xc0\x00\x02\x01"), (28, bytes.fromhex("20010db8" + "00"*11 + "01"))):
            name = b"\x03gfw\x04test\0" + struct.pack("!HH", typ, 1)
            req = struct.pack("!6H", typ, 0x0100, 1, 0, 0, 0) + name
            ans = (struct.pack("!6H", typ, 0x8180, 1, 1, 0, 0) + name +
                   struct.pack("!HHHIH", 0xc00c, typ, 1, 60, len(value)) + value)
            cases.extend([(False, 25000+typ, 53, req, ()), (True, 53, 25000+typ, ans, ())])
        for p in range(30000, 34998):
            for rev in (False, True):
                cases.append((rev, 10500, p, b"notify", ()))
    return rules, ids, cases


RULES, SIDS, CASES = expand()
DROP_SIDS = {pc["REQUEST"], pc["RETURN"]} | {s for s in SIDS[3:] if s % 2 == 0}


TCP_COUNT = 0
if TCP:
    stream = runpy.run_path(str(here / "tcp-pcap.py"))
    tcp_cases = [(bool(side), *struct.unpack_from("!HH", wire, 34), b"", hits)
                 for side, wire, hits in stream["cases"]()]
    TCP_COUNT = len(tcp_cases)
    if PROFILE == "tcp":
        RULES, SIDS, DROP_SIDS, CASES = b"", [], set(), []
    RULES += stream["RULES"]
    SIDS.extend(stream["SIDS"])
    DROP_SIDS.update(stream["DROP_SIDS"])
    CASES = tcp_cases + CASES


def query(body):
    conn = http.client.HTTPConnection("127.0.0.1", 8123, timeout=5)
    try:
        conn.request("POST", "/", body.encode())
        res = conn.getresponse()
        data = res.read()
        if res.status != 200:
            raise RuntimeError(data[:512])
        return [json.loads(line) for line in data.splitlines()]
    finally:
        conn.close()


def observations(policy):
    lines = ctl("show", "gfw", "shadow-log").splitlines()
    require(lines[0], f"GFW shadow {ENGINE} capture 1 overflow 0 fallbacks 0 sha256 {policy}")
    result = []
    for line in lines[1:]:
        m = re.fullmatch(r"worker ([12]) side (wan|lan) id (\d+) mask (\d+) would-drop ([01]) dns ([012])", line)
        if not m or int(m[4]) >= 1 << len(SIDS):
            raise ValueError(f"invalid receipt {line}")
        require(m[1], "1" if m[2] == "wan" else "2")
        result.append(dict(id=int(m[3]), direction=m[2], hits=[s for j, s in enumerate(SIDS)
                                                               if int(m[4]) & (1 << j)],
                           would_drop=m[5] == "1", dns=int(m[6])))
    return result


def start_ips():
    # Keep EVE packet logging inside this synthetic, network-isolated fixture.
    cfg = """%YAML 1.1
---
livedev:
  use-for-tracking: false
stream:
  inline: yes
mpm-algo: hs
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert:
            packet: yes
  - stats:
      enabled: yes
      filename: stats.log
      totals: yes
      threads: no
af-packet:
"""
    for i, (src, dst, mac) in enumerate((("ipsleft", "ipsright", pc["LAN_MAC"]),
                                         ("ipsright", "ipsleft", pc["WAN_MAC"]))):
        cfg += f"""  - interface: {src}
    threads: 1
    cluster-id: {91+i}
    cluster-type: cluster_flow
    defrag: no
    use-mmap: yes
    tpacket-v3: no
    copy-mode: ips
    copy-iface: {dst}
    bpf-filter: "ether src {mac.hex(':')}"
"""
    rules = RULES
    if FULL:
        # Retain the distribution's address groups, ports and protocol
        # settings without merging any default capture ports into the lab.
        stock = Path("/etc/suricata/suricata.yaml").read_text()
        for key in ("vars", "app-layer"):
            section = re.search(rf"^{key}:.*?^(?=[a-zA-Z0-9_-]+:|\.\.\.)", stock, re.S | re.M)
            if not section:
                raise ValueError(f"missing stock {key} section")
            cfg += "\n" + section[0]
        with gzip.open("/opt/all.rules.gz", "rb") as f:
            et = f.read(128 << 20)
            require(f.read(1), b"")
        require(sum(line.startswith(b"alert ") for line in et.splitlines()), 53265)
        rules += et
        digest = hashlib.sha256(et).hexdigest()
        require(digest, "df64eed6647b90bd1468982bcf0e71f54e96337731246e39b75356895ab1170e")
        print("ET Open sha256", digest)
    (base / "inline.rules").write_bytes(rules)
    (base / "inline.yaml").write_text(cfg)
    log = base / "suricata.log"
    program = ["suricata"]
    if os.environ.get("GFW_SHADOW_IPS") == "host8":
        program = ["/opt/ips8/lib/ld-linux-x86-64.so.2", "--library-path", "/opt/ips8/lib",
                   "/opt/ips8/suricata"]
    subprocess.run(program + ["-V"], check=True)
    with log.open("wb") as out:
        config = ["-c", "inline.yaml"]
        dump = subprocess.check_output([*program, *config, "--dump-config"], cwd=base, text=True, timeout=15)
        require(re.findall(r"^af-packet\.\d+\.interface = (\S+)", dump, re.M), ["ipsleft", "ipsright"])
        proc = subprocess.Popen(["taskset", "-c", "4,5", *program, "-vv", *config,
                                 "-S", "inline.rules", "--runmode", "workers", "--af-packet",
                                 "--init-errors-fatal", "-l", str(base)],
                                cwd=base, stdout=out, stderr=subprocess.STDOUT)
    for _ in range(2000 if FULL else 150):
        if proc.poll() is not None:
            break
        if "engine started" in log.read_text().lower():
            return proc
        time.sleep(0.1)
    if proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=15)
    raise RuntimeError(log.read_text()[-1600:])


def frames(packets):
    for ip, (rev, sp, dp, _, hits) in zip(packets, CASES, strict=True):
        deny = dp == 9999 or 30000 <= dp < 34998
        dst, src = pc["WAN_MAC"], pc["LAN_MAC"]
        eth = ((src+dst if rev else dst+src) + b"\x08\x00" + ip).ljust(60, b"\0")
        side = "lan" if rev else "wan"
        yield rev, eth, dict(id=int.from_bytes(ip[4:6], "big"), direction=side,
                            src=socket.inet_ntoa(ip[12:16]), dst=socket.inet_ntoa(ip[16:20]),
                            sport=sp, dport=dp, size=len(ip), rule=(f"{side}deny{dp}" if dp >= 30000
                                                                  else "deny" if deny else "allow"),
                            action="drop" if deny else "egress", hits=list(hits),
                            drop_sids=[sid for sid in hits if sid in DROP_SIDS])


def transact(originals):
    peers = []
    for name in ("lanpeer", "wanpeer"):
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
        s.bind((name, 0))
        peers.append(s)
    sent, output, delays = [], [], []

    def receive(until, target=None):
        while time.monotonic() < until:
            rx = select.select(peers, [], [], max(0, until-time.monotonic()))[0]
            for s in rx:
                frame = s.recv(2048)
                now = time.monotonic_ns()
                pid = int.from_bytes(frame[18:20], "big")
                if not 1 <= pid <= len(sent):
                    raise ValueError(f"unknown frame {pid}")
                reverse, orig, _ = originals[pid-1]
                require(frame, orig)
                require(s is peers[not reverse], True)
                output.append(pid)
                delays.append((now-sent[pid-1])/1000)
                if pid == target:
                    return

    for i, (reverse, frame, _) in enumerate(originals):
        sent.append(time.monotonic_ns())
        require(peers[reverse].send(frame), len(frame))
        if i < TCP_COUNT and not originals[i][2]["drop_sids"]:
            # Allow the peer to respond only after actually seeing the frame.
            receive(time.monotonic() + 1, i + 1)
        elif i % 64 == 63:
            receive(time.monotonic() + .005)
    # Continue after the expected output count to detect duplicate frames.
    receive(time.monotonic() + 1.5)
    for s in peers:
        s.close()
    if delays:
        delays.sort()
        print("Fixture output latency in us (includes generator scheduling)",
              f"p50={delays[len(delays)//2]:.1f} p99={delays[len(delays)*99//100]:.1f}",
              f"max={delays[-1]:.1f} input_window_ms={(sent[-1]-sent[0])/1e6:.2f}")
    return sorted(output)


def check_journal(start):
    recovering = os.environ.get("GFW_SHADOW_RECOVER") == "1"
    target = len(CASES)
    for _ in range(200):
        state = json.loads((base / "collector.json").read_text())
        ram = state["async"]
        require((state["lost"], state["evicted"], state["buffer_overflow"], ram["lost"], ram["failures"]),
                (0, 0, 0, 0, 0))
        if (ram["vpp_saved"] == target and not ram["queued"] and
                (recovering or state["confirmed"] == target)):
            break
        time.sleep(0.1)
    else:
        raise RuntimeError("packet journal missed deadline")
    require(ram["accepted"], target)
    if recovering:
        require(state["confirmed"], 0)
    else:
        require((state["queued"], state["buffered"], state["flight_rows"]), (0, 0, 0))
    if os.environ.get("GFW_SHADOW_DISK") == "slow":
        require(state["sync_delay_ms"], 40)
        require(state["delayed_syncs"] > 0, True)
        require(state["delayed_rows"], target)
        print("Delayed WAL commits", state["delayed_syncs"], "rows", state["delayed_rows"], "extra ms each", state["sync_delay_ms"])
    else:
        require(state.get("delayed_syncs", 0), 0)
    print("Collector RAM peak", ram["peak"], "rows,", ram["peak_bytes"], "bytes, saved", ram["vpp_saved"],
          "WAL queued", state["queued"], "confirmed", state["confirmed"],
          f"observed by {(time.monotonic()-start):.3f}s including test wait")


def collect(originals, policy):
    start = time.monotonic()
    proc = start_ips()
    print(f"IPS startup_s={time.monotonic()-start:.3f}", flush=True)
    try:
        if os.environ.get("GFW_SHADOW_RECOVER") == "1":
            (SYNC / "pause").touch(exist_ok=False)
            for _ in range(150):
                if (SYNC / "paused").is_file():
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError("database was not paused")
        cpu = Path("/sys/fs/cgroup/cpu.stat")
        def usage():
            return int(dict(line.split() for line in cpu.read_text().splitlines())["usage_usec"])
        start = time.monotonic()
        used = usage() if cpu.exists() else None
        output = transact(originals)
        if used is not None:
            print(f"Fixture including 1.5s output wait: wall_s={time.monotonic()-start:.3f}",
                  f"engine_container_cpu_s={(usage()-used)/1e6:.3f}")
        require(proc.poll(), None)
    finally:
        proc.send_signal(signal.SIGINT)
        require(proc.wait(timeout=15), 0)
    events = [json.loads(line) for line in (base / "eve.json").read_text().splitlines()]
    for event in events:
        if event["event_type"] == "alert":
            frame = base64.b64decode(event["packet"], validate=True)
            pid = int.from_bytes(frame[18:20], "big")
            if not 1 <= pid <= len(originals) or frame != originals[pid-1][1]:
                raise ValueError(f"EVE did not match original frame {pid}")
    log = (base / "suricata.log").read_text()
    count = len(SIDS) + (53265 if FULL else 0)
    if not re.search(rf"\b{count} rules successfully loaded, 0 rules failed", log):
        raise RuntimeError(log[-1600:])
    print("Suricata loaded", count, "signatures")
    stats = {}
    for line in (base / "stats.log").read_text().splitlines():
        fields = [s.strip() for s in line.split("|")]
        if len(fields) == 3 and fields[1] == "Total":
            stats[fields[0]] = int(fields[2])
    obs = observations(policy)
    print("IPS", {k: v for k, v in stats.items() if k.startswith("ips.")}, "outputs", len(output))
    if TCP:
        report = ctl("show", "gfw", "shadow-tcp")
        print(report)
        require(report.count("failed 0 "), 4)
        for key, expected in (("checked", TCP_COUNT), ("created", 8), ("unsupported", 0), ("replays", 1)):
            require(sum(map(int, re.findall(rf"\b{key} ([0-9]+)", report))), expected)
    summary = live["snapshot"]()
    print(*[s for s in summary if " sid " not in s], sep="\n")
    expected = [f"GFW shadow observation only rules {len(SIDS)} sha256 {policy}"]
    for side in ("wan", "lan"):
        group = [o for o in obs if o["direction"] == side]
        hits = Counter(sid for o in group for sid in o["hits"])
        if TCP:
            require(hits, Counter(sid for _, _, p in originals if p["direction"] == side for sid in p["hits"]))
        else:
            require(set(hits), set(SIDS))
        expected.append(f"GFW shadow {side} checked {len(group)} skipped 0 "
                        f"would-drop {sum(o['would_drop'] for o in group)}")
        for sid in SIDS:
            action = "drop" if sid in DROP_SIDS else "alert"
            expected.append(f"GFW shadow {side} sid {sid} action {action} hits {hits[sid]}")
    require(summary, expected)
    require(stats.get("capture.kernel_drops", 0), 0)
    require(stats["decoder.pkts"], len(obs))
    require(stats["ips.accepted"], len(output))
    require(stats["ips.blocked"], len(obs) - len(output))
    require(stats["ips.drop_reason.rules"], stats["ips.blocked"])
    wal = ctl("show", "gfw", "wal", "stats")
    if f"acked {len(CASES)} pending 0 lost 0 uncertain 0 errors 0 " not in wal:
        raise RuntimeError(wal)
    print(wal)
    check_journal(start)
    peak = Path("/sys/fs/cgroup/memory.peak")
    if peak.exists():
        print("Test container memory peak (bytes)", peak.read_text().strip())
    return dict(observed=obs, alerts=events, egress=output, policy=policy)


def verify(packets, originals, evidence):
    for _ in range(100):
        rows = query("SELECT event_id, flow_id, direction, src, dst, sport, dport, "
                     "toUInt32(bytes) AS size, proto, action, rule FROM gfw_traffic_v1 "
                     "WHERE kind='vpp' AND packets=1 AND proto IN (6,17) ORDER BY event_id DESC FORMAT JSONEachRow")
        if len(rows) >= len(CASES):
            break
        time.sleep(0.2)
    require(query("SELECT toUInt32(count()) AS n FROM gfw_traffic_v1 FORMAT JSONEachRow"),
            [{"n": len(CASES)}])
    mapped = identify(rows, packets)
    records = reconcile([x[2] for x in originals], mapped, original_ips=packets, **evidence)
    shadow = {o["id"]: o for o in evidence["observed"]}
    events = {r["id"]: r for r in mapped}
    for r in records:
        pid = r["packet_id"]
        event = events[pid]
        dns = shadow.get(pid, {}).get("dns", 0)
        require(dns, 1 if event["dport"] == 53 else 2 if event["sport"] == 53 else 0)
        app, group, action = "", "", ""
        if FULL and pid in shadow:
            parts = event["flow_id"].split("|")
            require(len(parts), 12)
            app, group, action = parts[2], parts[4], parts[10]
            if dns:
                require((app, group, action, parts[11]), ("DNS", "DNS", "allow", "1"))
            else:
                require((app, group, action, parts[11]), ("Unknown", "", "log", "0"))
        elif FULL:
            require(len(event["flow_id"].split("|")) in (7, 9), True)
        r.update(dns=dns, application=app, l7_group=group, l7_action=action)
    if FULL:
        require(len({(r["direction"], r["rule"]) for r in mapped}), 10000)
        require(sum(r["dns"] > 0 for r in records), 4)
        print("ACL matched 10000/10000 directional rules, nDPI", len(shadow), "DNS query/reply 4/4")
    # This additional table is lab evidence linked to unaltered packet rows.
    query("""CREATE TABLE gfw_shadow_receipts (
      event_id String, packet_id UInt16, direction String, policy FixedString(64),
      acl_rule String, acl_action String, shadow_hits Array(UInt32), ips_hits Array(UInt32),
      ips_action String, forwarded Bool, reason String, dns UInt8,
      application String, l7_group String, l7_action String
    ) ENGINE=MergeTree ORDER BY packet_id""")
    query("INSERT INTO gfw_shadow_receipts FORMAT JSONEachRow\n" +
          "\n".join(json.dumps(r) for r in records))
    stored = query("SELECT * FROM gfw_shadow_receipts ORDER BY packet_id FORMAT JSONEachRow")
    require(stored, records)
    totals = query("SELECT toUInt32(count()) AS n, toUInt32(uniqExact(t.event_id)) AS ids "
                   "FROM gfw_traffic_v1 t INNER JOIN gfw_shadow_receipts r ON t.event_id=r.event_id "
                   "WHERE r.acl_rule=t.rule AND r.acl_action=t.action AND r.direction=t.direction FORMAT JSONEachRow")
    require(totals, [{"n": len(records), "ids": len(records)}])
    (SYNC / "receipts.jsonl").write_text("".join(json.dumps(r)+"\n" for r in stored))
    print("PASS inline", ENGINE, "ClickHouse unique", len(stored),
          "reasons", dict(Counter(r["reason"] for r in stored)))


def corpus(directory):
    # Reserve the first IPv4 IDs for TCP. Assign the rest without
    # renumbering TCP frames or rewriting any of their checksums.
    packets = pc["capture"](directory / "udp.pcap", CASES[TCP_COUNT:], first_id=TCP_COUNT+1)
    if TCP:
        packets[:0] = [frame[14:14+int.from_bytes(frame[16:18], "big")] for _, frame, _ in stream["cases"]()]
    return packets


def main():
    require(os.environ.get("GFW_AUDIT_LAB"), "isolated")
    require(os.environ.get("GFW_SHADOW_TEST"), "private-container")
    require(ENGINE in ("hs", "scalar"), True)
    os.umask(0o077)
    packets = corpus(base)
    originals = list(frames(packets))
    file = SYNC / "expected"
    blob = pc["execute"](["/stage/linux-compiler"], RULES)
    digest = hashlib.sha256(blob).hexdigest()
    if sys.argv[1:] == ["replay"]:
        require({i for _, i in socket.if_nameindex()}, {"lo"})
        s = json.loads((base / "collector.json").read_text())
        require((s["recovered"], s["confirmed"], s["queued"]), (len(CASES), len(CASES), 0))
        evidence = json.loads(file.read_text())
        require(evidence["policy"], digest)
    else:
        require(live["setup"](RULES, ENGINE == "hs", FULL).split()[-1], digest)
        evidence = collect(originals, digest)
        if os.environ.get("GFW_SHADOW_RECOVER") == "1":
            file.write_text(json.dumps(evidence))
            print("PASS before collector crash", len(CASES), "saved, zero confirmed")
            return
    verify(packets, originals, evidence)


if __name__ == "__main__":
    main()
