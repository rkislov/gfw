"""Validate numbered UDP echoes, TCP, NAT, two blocked probes and the audit log."""
import json
import os
import pathlib
import select
import socket
import struct
import subprocess
import sys
import time
import urllib.request

PROFILE = os.getenv("GFW_AUDIT_PROFILE", "smoke")
DNS = PROFILE == "dns"
PORT = 53 if DNS else 9000
ACL = int(os.getenv("GFW_ACL_SIZE") or 0)
PRIMARY = {5000:5000, 20000:5000, 10000:9996, 50000:9996, 100000:9996}.get(ACL, 2000) if PROFILE in ("dns", "udp") else 0
SCALE = ACL - 1 if ACL else 0
TRACE = os.getenv("GFW_TRACE_PROBES")=="1"
DURATION = int(os.getenv("GFW_STREAM_SECONDS", "0"))
PPS = int(os.getenv("GFW_STREAM_PPS", "256"))
if DURATION:
    if not (1 <= DURATION <= 86400 and 32 <= PPS <= 4096 and PROFILE == "udp" and not TRACE):
        raise ValueError("continuous run requires UDP without unique port probes")
COUNT = DURATION * PPS if DURATION else (1024 if PROFILE=="smoke" and os.getenv("GFW_PRIVATE_TICKETS")=="1" else 20000)
WINDOW = 32
# IP lengths including the 20-byte IPv4 and 8-byte UDP headers.
SIZES = (64, 128, 512, 1500) if os.getenv("GFW_PACKET_MIX") == "1" else (540,)
PAYLOAD = bytes(range(256)) * 4096
WAN = "198.51.100.2"


def datagram(n, response=False):
    if not DNS:
        return n.to_bytes(SIZES[n % len(SIZES)] - 28, "big")

    def pack(*args):
        return struct.pack("!" + "H" * len(args), *args)

    # EDNS padding keeps queries and replies at the same size as plain UDP.
    data = pack(n, 0x8180 if response else 0x0100, 1, int(response), 0, 1)
    data += b"\x05audit\x07example\x00" + pack(1, 1)
    if response:
        data += pack(0xc00c, 1, 1, 0, 60, 4) + bytes([192, 0, 2, 22])
    pad = 512 - len(data) - 15
    return data + b"\x00" + pack(41, 1232, 0, 0, pad + 4, 12, pad) + bytes(pad)


def number(data, response=False):
    n = int.from_bytes(data[:2] if DNS else data, "big")
    assert data == datagram(n, response)
    return n


def server():
    listeners = []
    for port in (PORT, 9001, 9002):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((WAN, port))
        listeners.append(s)
    web = socket.create_server((WAN, 8080))
    web.settimeout(8)
    stream = socket.create_server((WAN, 8443))
    stream.settimeout(8)
    pathlib.Path("/tmp/listening").touch()
    # The ACL sweep does not send any echo packets. Check forbidden
    # arrivals throughout it, but start the DNS timeout with the DNS phase.
    if ACL:
        deadline = time.monotonic() + 900
        while not pathlib.Path("/tmp/acl_sent").exists():
            assert time.monotonic() < deadline, "ACL sweep timeout"
            if select.select(listeners, [], [], .25)[0]:
                break
    seen = set()
    for seq in range(COUNT):
        ready, _, _ = select.select(listeners, [], [], 15)
        assert ready == listeners[:1], ("missing or prohibited packet", seq)
        data, peer = ready[0].recvfrom(1500)
        assert peer[0] == "198.51.100.1"
        n = number(data)
        # Windows are sent sequentially, with arbitrary arrival order inside each.
        if seq % WINDOW == 0:
            seen.clear()
        assert n // WINDOW == seq // WINDOW and n < COUNT and n not in seen
        seen.add(n)
        ready[0].sendto(datagram(n, True), peer)
    with stream.accept()[0] as conn:
        conn.settimeout(6)
        assert conn.getpeername()[0] == "198.51.100.1"
        received = bytearray()
        while True:
            data = conn.recv(65536)
            if not data:
                break
            received.extend(data)
        assert received == PAYLOAD
        conn.sendall(b"ok")
    for probe in ("clean", "file", "blocked"):
        # A denied request can be stopped before accept(). Require the
        # independent client handshake, SYN counts and nDPI drop below.
        # Neither an accepted socket nor a missing one may deliver data.
        if probe == "blocked" and not select.select([web], [], [], 3)[0]:
            print("nDPI probe stopped before accept")
            break
        with web.accept()[0] as conn:
            conn.settimeout(3)
            data = b""
            try:
                data = conn.recv(4096)
            except (TimeoutError, ConnectionResetError):
                pass
            if probe == "blocked":
                assert not data, "nDPI allowed forbidden name"
                continue
            assert b"GET /" in data
            payload = b"GFW-file-marker" if probe == "file" else b"GFW-safe-sample"
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 15\r\nConnection: close\r\n\r\n" + payload)
    assert not select.select(listeners, [], [], .5)[0], "unexpected packet"


def wait_acl_receiver(sent):
    # Every 32nd probe should arrive. Bound outstanding probes when
    # testing rule coverage, without ever retransmitting or skipping IDs.
    expected = sent // 32
    deadline = time.monotonic() + 30
    while True:
        chain = json.loads(subprocess.check_output([
            "ip", "netns", "exec", "wan", "nft", "-j", "list",
            "chain", "inet", "sink", "measure"]))
        count, = [x["counter"]["packets"] for entry in chain["nftables"]
                  for x in entry.get("rule", {}).get("expr", []) if "counter" in x]
        if count == expected:
            return
        if count > expected or time.monotonic() >= deadline:
            raise AssertionError(("ACL probe window", sent, count, expected))
        time.sleep(.025)


def client():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        if TRACE:
            s.bind(("192.0.2.2",41000))
        s.settimeout(2)
        s.sendto(b"deny", (WAN, 9001))
        s.sendto(b"audit-deny", (WAN, 9002))
        for idx in range(PRIMARY):
            s.sendto(b"linux-deny", (WAN if idx < 5000 else "198.51.100.3", 60000 + idx%5000))
            if idx % 16 == 15:
                time.sleep(.007)
        s.settimeout(8)
        for idx in range(SCALE):
            s.sendto(b"blocked-rule-probe", (WAN if idx < 50000 else "198.51.100.3", 10000 + idx % 50000))
            if idx % 16 == 15:
                time.sleep(.014)
            if idx % 512 == 511:
                wait_acl_receiver(idx + 1)
        if ACL:
            pathlib.Path("/tmp/acl_sent").touch()
        sockets = []
        start = time.monotonic()
        for base in range(0, COUNT, WINDOW):
            sender = s
            if PRIMARY and not TRACE and not DURATION:
                # Keep each source port bound until the last window completes.
                sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sockets.append(sender)
                sender.settimeout(6)
            pending = set(range(base, min(COUNT, base + WINDOW)))
            # Send all IDs, including 0x0400, in a fixed order. With 0x0400
            # first, Suricata 8.0.3 detects DCE/RPC on this DNS flow.
            if TRACE:
                # A unique, non-reused port per request plus direction is a
                # wire witness in this isolated one-to-one NAT topology.
                batch = []
                for n in sorted(pending, reverse=True):
                    sock = socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
                    sock.bind(("192.0.2.2",20000+n))
                    sock.settimeout(8)
                    sock.sendto(datagram(n),(WAN,PORT))
                    batch.append((n,sock))
                for n,sock in batch:
                    with sock:
                        reply,addr=sock.recvfrom(1500)
                        assert addr==(WAN,PORT) and number(reply,True)==n
                continue
            for n in sorted(pending, reverse=True):
                sender.sendto(datagram(n), (WAN, PORT))
            while pending:
                try:
                    reply, addr = sender.recvfrom(1500)
                except TimeoutError as exc:
                    raise AssertionError(("missing replies", base, sorted(pending))) from exc
                assert addr == (WAN, PORT)
                pending.remove(number(reply, True))
            if DURATION:
                time.sleep(max(0, start + min(COUNT, base + WINDOW)/PPS - time.monotonic()))
        for sender in sockets:
            sender.close()
        print("IPv4 sizes", SIZES if not DNS else (540,))
        print("echoes", COUNT, "elapsed_s", round(time.monotonic() - start, 3))

    with socket.create_connection((WAN, 8443), timeout=6) as conn:
        # sendall has one deadline for the entire MiB. Keep the connect
        # and peer idle limits independent on a slow virtual audit disk.
        conn.settimeout(60)
        conn.sendall(PAYLOAD)
        conn.shutdown(socket.SHUT_WR)
        conn.settimeout(6)
        assert conn.recv(2, socket.MSG_WAITALL) == b"ok"


    for probe in ("clean", "file", "blocked"):
        with socket.create_connection((WAN, 8080), timeout=3) as conn:
            host = b"blocked.example" if probe == "blocked" else b"safe.example"
            conn.sendall(b"GET /sample.bin HTTP/1.1\r\nHost: " + host + b"\r\nConnection: close\r\n\r\n")
            conn.settimeout(2)
            data = bytearray()
            try:
                while chunk := conn.recv(4096):
                    data.extend(chunk)
            except (TimeoutError, ConnectionResetError):
                pass
            print(probe, len(data))
            if probe == "clean":
                assert data.endswith(b"GFW-safe-sample")
            else:
                assert b"GFW-file-marker" not in data and b"GFW-safe-sample" not in data


NATIVE = int(os.getenv("GFW_LAB_VPP_L7") == "1")


def native():
    # The two original packets both pass Linux IPS. The additional VPP
    # policy must block just the first request and the second reply.
    assert NATIVE and DNS and ACL == 10000 and os.getenv("GFW_AUDIT_LAB") == "isolated"
    def endpoint(side, host, port):
        ns = os.open("/run/netns/" + side, os.O_RDONLY)
        try:
            os.setns(ns, 0)
        finally:
            os.close(ns)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(4)
        s.bind((host, port))
        return s

    lan = [endpoint("lan", "192.0.2.2", port) for port in (8052, 8053)]
    targets = ("198.51.100.3", WAN)
    wan = [endpoint("wan", addr, PORT) for addr in targets]
    for i, sender in enumerate(lan):
        sender.sendto(datagram(8052+i), (targets[i], PORT))
    data, peer = wan[1].recvfrom(1500)
    assert data == datagram(8053) and peer == ("198.51.100.1", 8053)
    wan[1].sendto(datagram(8053, True), peer)
    assert not select.select(wan + lan, [], [], 2)[0], "prohibited packet arrived"


def verify():
    nft = json.loads(subprocess.check_output(["nft", "-j", "list", "table", "inet", "gfw_ips"]))
    counts = {}
    for entry in nft["nftables"]:
        rule = entry.get("rule", {})
        if "comment" in rule:
            counts[rule["comment"]] = next(x["counter"]["packets"] for x in rule["expr"] if "counter" in x)
    print("independent counters", counts)
    if ACL:
        sent, tcp = {}, {}
        for side in ("lan", "wan"):
            state = json.loads(subprocess.check_output([
                "ip", "netns", "exec", side, "nft", "-j", "list", "table", "inet", "audit_source"]))
            sent[side], = [expr["counter"]["packets"] for entry in state["nftables"]
                           for expr in entry.get("rule", {}).get("expr", []) if "counter" in expr]
            ns = [] if os.environ["GFW_PATH"] == "linux" else ["ip", "netns", "exec", "fabric"]
            link = json.loads(subprocess.check_output(
                ns + ["nft", "-j", "list", "table", "netdev", "witness_" + side]))
            probes = {rule["comment"]: expr["counter"]["packets"]
                      for item in link["nftables"] if (rule := item.get("rule"))
                      for expr in rule["expr"] if "counter" in expr}
            tcp[side] = probes["client" if side == "lan" else "server"]
        print("TCP at origin", tcp)
        assert tcp == {"lan": counts["stream"] + counts["web"], "wan": counts["replies"] - COUNT - NATIVE}
        print("UDP at origin", sent)
        assert sent == {"lan": PRIMARY + SCALE + COUNT + 2 + 2*NATIVE, "wan": COUNT + NATIVE}
        assert sent["lan"] == counts["primary"] + counts["scale"] + counts["echo"] + counts["denied"]
    assert counts["scale_snat"] == SCALE and counts["primary_leaks"] == 0
    assert counts["default_syn"] == 1 and counts["sdwan_syn"] == 2, "SD-WAN selection"
    assert counts["echo"] == COUNT + 1 + 2*NATIVE and counts["denied"] == 1
    assert counts["stream"] > 0 and counts["replies"] > COUNT
    assert counts["inspected"] == counts["stream"] + counts["echo"] + (SCALE if ACL else 0) + counts["replies"] - counts["web_replies"]
    assert 0 < counts["files"] < counts["web"] + counts["web_replies"]
    assert counts["delivered"] < counts["inspected"] + counts["files"] - 1
    def query(sql):
        with urllib.request.urlopen("http://127.0.0.1:8123/", (sql+" FORMAT JSONEachRow").encode(), timeout=600 if DURATION else (60 if ACL >= 50000 else 6)) as response:
            return [json.loads(line) for line in response]
    if ACL:
        expected = set(range(31, SCALE, 32))
        sink = json.loads(subprocess.check_output(["ip", "netns", "exec", "wan", "nft", "-j", "list", "table", "inet", "sink"]))
        received = set()
        packets = 0
        for item in sink["nftables"]:
            for v in item.get("set", {}).get("elem", []):
                addr, port = (v["elem"]["val"] if "elem" in v else v)["concat"]
                assert addr in (WAN, "198.51.100.3")
                received.add((50000 if addr != WAN else 0) + port - 10000)
            for expr in item.get("rule", {}).get("expr", []):
                if "counter" in expr:
                    packets += expr["counter"]["packets"]
        print("ACL receiver", packets, "expected", len(expected), "mismatch", sorted(received ^ expected)[:10])
        assert packets == len(expected) and received == expected
        result = query("""SELECT count() AS n, uniqExact(dst,dport) AS ports,
          countIf(rule!=concat('acl',leftPad(toString(dport-10000+if(dst='198.51.100.3',50000,0)),5,'0'))) AS wrong
          FROM gfw_traffic_v1 WHERE kind='packet' AND direction='original'
          AND proto=17 AND dport BETWEEN 10000 AND 59999""")[0]
        print("ACL coverage", result)
        assert int(result["ports"]) == int(result["n"]) == counts["scale"] == SCALE
        assert int(result["wrong"]) == 0
        assert int(query("""SELECT count() AS n FROM gfw_traffic_v1 WHERE kind='packet' AND proto=17 AND
         ((direction='reply' AND rule='pass-lan') OR (direction='original' AND rule='pass-wan' AND dport<10000))""")[0]["n"]) == 2*COUNT+2+NATIVE
    if os.environ["GFW_PATH"] != "linux":
        # Post-ACL, post-NAT VPP output. Ignore local IPv6 control traffic.
        output = query("""SELECT direction, count() AS n, uniqExact(event_id) AS ids,
            countIf((direction='wan' AND (src!='198.51.100.1' OR dst NOT IN ('198.51.100.2','198.51.100.3'))) OR
                    (direction='lan' AND (dst!='192.0.2.2' OR src!='198.51.100.2'))) AS wrong,
            countIf(proto=17 AND direction='wan' AND dport IN (9001,9002)) AS forbidden
            FROM gfw_traffic_v1 WHERE kind='vpp' AND action='egress' AND proto IN (6,17)
            GROUP BY direction""")
        print("VPP egress", output)
        if os.getenv("GFW_PRIVATE_TICKETS") == "1":
            witness = query("""SELECT count() AS n, countIf(np=1 AND nr=1 AND nv=1 AND hints=1
                  AND direct=right_side AND nr_reply=1-direct AND ticket BETWEEN 2684354560 AND 2952790015) AS exact
                FROM (SELECT toUInt64OrZero(splitByChar('|',flow_id)[9]) AS ticket,
                    countIf(kind='packet') AS np, countIf(kind='rule') AS nr, countIf(kind='vpp') AS nv,
                    countIf(kind='packet' AND direction='original') AS direct,
                    countIf(kind='vpp' AND direction='wan') AS right_side,
                    countIf(kind='rule' AND direction='reply') AS nr_reply,
                    uniqExact(splitByChar('|',flow_id)[7]) AS hints
                  FROM gfw_traffic_v1 WHERE proto=17 AND (dport IN (53,9000) OR sport IN (53,9000))
                    AND (kind IN ('packet','vpp') OR (kind='rule' AND direction IN ('forward','reply')))
                  GROUP BY ticket)""")[0]
            print("Private ID both directions",witness)
            assert int(witness["n"])==int(witness["exact"])==2*COUNT+3*NATIVE
        assert all(r["n"] == r["ids"] and not int(r["wrong"]) and not int(r["forbidden"]) for r in output)
        dropped = SCALE-SCALE//32 if ACL else 0
        if ACL and os.environ.get("GFW_MODULE_ACL") == "1":
            observed = query("""SELECT count() AS n, uniqExact(rule) AS rules,
                countIf(action='drop') AS denied,
                countIf(rule!=concat('acl',leftPad(toString(dport-10000+if(dst='198.51.100.3',50000,0)),5,'0'))
                 OR (action='drop')!=((dport-10000+if(dst='198.51.100.3',50000,0))%32!=31)) AS wrong
                FROM gfw_traffic_v1 WHERE kind='vpp' AND direction='wan' AND proto=17 AND dport BETWEEN 10000 AND 59999""")[0]
            print("GFW module decisions",observed)
            assert int(observed["n"])==int(observed["rules"])==SCALE and int(observed["denied"])==dropped and int(observed["wrong"])==0
        assert {r["direction"]: int(r["n"]) for r in output} == {
            "wan": counts["tx_wan"]-dropped-NATIVE, "lan": counts["tx_lan"]-NATIVE}
        if NATIVE:
            groups = query("""SELECT rule,direction,action,count() AS n,uniqExact(event_id) AS ids,
                countIf(f[3]!='DNS' OR f[5]!=concat('DNS ',direction) OR f[12]!='1'
                    OR f[11]!=if(startsWith(rule,'vpp-deny-'),'drop',if(direction='wan','log','allow'))
                    OR length(f[7])!=32 OR (rule='vpp-deny-wan' AND (sport!=8052 OR dport!=53))
                    OR (rule='vpp-deny-lan' AND (sport!=53 OR dport!=8053))) AS bad
                FROM (SELECT *,splitByChar('|',flow_id) AS f FROM gfw_traffic_v1
                    WHERE kind='vpp' AND (startsWith(rule,'pass-') OR startsWith(rule,'vpp-deny-') OR length(f)>=11))
                GROUP BY rule,direction,action""")
            assert all(r["n"]==r["ids"] and not int(r["bad"]) for r in groups), groups
            assert {(r["rule"],r["direction"],r["action"]): int(r["n"]) for r in groups} == {
                ("pass-wan","wan","egress"): COUNT+1, ("pass-lan","lan","egress"): COUNT,
                ("vpp-deny-wan","wan","drop"): 1, ("vpp-deny-lan","lan","drop"): 1}, groups
            print("Native L7 decisions",groups)
            # Include Linux and IPS denies, VPP ACL denies and both native
            # L7 drops. The external peer and ports are stable across the
            # dedicated fixture's SNAT. Never compare only aggregate sums.
            paths = query("""SELECT rev, sum(p) AS packets,
                    countIf(p!=1 OR r!=1 OR length(trace)!=32) AS bad,
                    countIf(v!=expected) AS wrong_exit
                FROM (SELECT direction IN ('reply','lan') AS rev, if(rev,src,dst) AS remote_ip,
                    sport,dport,splitByChar('|',flow_id)[7] AS trace,
                    countIf(kind='packet') AS p, countIf(kind='rule') AS r,countIf(kind='vpp') AS v,
                    if(NOT rev AND (dport IN (9001,9002) OR dport BETWEEN 60000 AND 64999),0,1) AS expected
                  FROM gfw_traffic_v1 WHERE
                    (kind IN ('vpp','packet') OR (kind='rule' AND direction IN ('forward','reply'))) AND proto=17
                  GROUP BY rev,remote_ip,sport,dport,trace) GROUP BY rev ORDER BY rev""")
            print("UDP packet and rule paths", paths)
            assert {int(r["rev"]): int(r["packets"]) for r in paths} == {0: sent["lan"], 1: sent["wan"]}
            assert all(int(r["bad"]) == int(r["wrong_exit"]) == 0 for r in paths)
            # Separate the forbidden HTTP name from the file-marker case.
            # Retransmission counts depend on the kernel and IPS timing.
            web_flows = query("""SELECT groupArrayIf(action,kind='l7') AS decisions,
                    groupArrayIf(splitByChar('|',flow_id)[5],kind='l7') AS groups_l7,
                    countIf(kind='packet') AS p, countIf(kind='rule') AS r, countIf(kind='vpp') AS v
                FROM gfw_traffic_v1 WHERE
                    (kind IN ('l7','packet','vpp') OR (kind='rule' AND direction IN ('forward','reply')))
                    AND proto=6 AND (sport=8080 OR dport=8080)
                GROUP BY if(dport=8080,sport,dport)""")
            print("HTTP paths", web_flows)
            assert all(int(f["p"]) == int(f["r"]) >= int(f["v"]) for f in web_flows)
            assert sorted((f["decisions"], f["groups_l7"], int(f["p"]) > int(f["v"]))
                          for f in web_flows) == [
                (["drop"], ["Forbidden"], True), (["log"], ["Web"], False), (["log"], ["Web"], True)]
            forbidden, = [f for f in web_flows if f["decisions"] == ["drop"]]
            assert int(forbidden["p"]) - int(forbidden["v"]) == counts["web"] + counts["web_replies"] - counts["files"]
    rows = query("""SELECT kind, direction, if(kind='packet','',rule) AS matched,action,count() AS n,uniqExact(event_id) AS ids
             FROM gfw_traffic_v1 WHERE kind='packet' OR (kind='rule' AND direction IN ('forward','reply'))
             GROUP BY kind,direction,matched,action""")
    for r in rows:
        r["rule"] = r.pop("matched")
    assert counts["primary"] == PRIMARY and counts["scale"] == SCALE
    checks = [r for r in rows if r["rule"].startswith("scale")]
    rows = [r for r in rows if not r["rule"].startswith("scale")]
    assert len(checks) == PRIMARY
    assert {r["rule"] for r in checks} == {f"scale{i:04d}" for i in range(PRIMARY)}
    assert all(int(r["n"]) == 1 and r["action"] == "drop" for r in checks)
    print("verified Linux deny rules", len(checks))
    wrong=query("""SELECT count() AS n FROM gfw_traffic_v1 WHERE proto=17
        AND dst IN ('198.51.100.2','198.51.100.3') AND dport BETWEEN 60000 AND 64999 AND
        (kind='vpp' OR (kind='rule' AND (direction!='forward' OR action!='drop'
         OR rule!=concat('scale',leftPad(toString(dport-60000+if(dst='198.51.100.3',5000,0)),4,'0')))))""")[0]
    assert int(wrong['n'])==0, wrong
    assert all(r["n"] == r["ids"] for r in rows)
    actual = {(r["kind"],r["direction"],r["rule"],r["action"]): int(r["n"]) for r in rows}
    print("ClickHouse", actual)
    hooks = json.loads(subprocess.check_output(["nft","-j","list","counters","inet","gfw"]))
    seen = {v["name"]:v["packets"] for entry in hooks["nftables"] if (v:=entry.get("counter"))}
    print("FORWARD before and after queue",seen["gfw_audit_forward"],seen["gfw_audit_reinjected"])
    assert seen["gfw_audit_forward"] == seen["gfw_audit_reinjected"] == sum(n for k,n in actual.items() if k[0]=="packet")
    if os.getenv("GFW_PATH")=="linux":
        local=query("""SELECT direction,count() AS n FROM gfw_traffic_v1 WHERE kind='rule'
            AND action='observed' AND rule='@local' AND proto=6
            AND ((direction='input' AND dport=8443) OR (direction='output' AND sport=8443)) GROUP BY direction""")
        print("Gateway observations",local)
        assert {r["direction"]:int(r["n"]) for r in local}=={"input":1,"output":1}
    assert int(query("SELECT count() AS n FROM gfw_traffic_v1 WHERE kind='l7' AND rule='web' AND action='drop'")[0]["n"]) == 1
    # In this topology Masquerade runs after FORWARD. Every observed tuple
    # must therefore have a firewall result on the same side of the NAT.
    gaps = query("""SELECT count() AS mismatches FROM (
        SELECT src,dst,sport,dport,proto,direction='reply' AS reverse,
               countIf(kind='packet') AS observed, countIf(kind='rule') AS decisions
        FROM gfw_traffic_v1
        WHERE kind='packet' OR (kind='rule' AND direction IN ('forward','reply'))
        GROUP BY src,dst,sport,dport,proto,reverse,splitByChar('|',flow_id)[7]
        HAVING observed != decisions)""")
    print("Firewall tuple mismatches", gaps)
    # Check every classified trigger independently of the server report.
    # An L7 verdict may be cached for later packets in the same connection.
    if DNS and TRACE:
        links = query("""SELECT countIf(l>0) AS triggers, countIf(l>0 AND
               (l!=1 OR p!=1 OR serial<2684354560 OR serial>2952790015)) AS bad
            FROM (SELECT splitByChar('|',flow_id)[7] AS trace,
                    toUInt64OrZero(splitByChar('|',flow_id)[9]) AS serial,
                    countIf(kind='packet') AS p, countIf(kind='l7') AS l
                FROM gfw_traffic_v1 WHERE kind IN ('packet','l7')
                GROUP BY trace,serial,zone,splitByChar('|',flow_id)[1])""")[0]
        print("L7 trigger tickets",links)
        assert int(links["triggers"])>=COUNT and int(links["bad"])==0
    stamps=query("""SELECT proto, count() AS pairs, countIf(p=r AND p>0) AS stamped,
      countIf(p=0 OR r=0) AS unavailable,
      countIf(p!=r AND p>0 AND r>0) AS changed,
      countIf(p!=r AND p>0 AND r>0 AND cf=rf AND notEmpty(cf)) AS same_flow,
      minIf(p,p!=r AND p>0) AS example_packet, argMinIf(r,p,p!=r AND p>0) AS example_rule
      FROM (SELECT proto,anyIf(toUInt64OrZero(splitByChar('|',flow_id)[8]),kind='packet') AS p,
       anyIf(toUInt64OrZero(splitByChar('|',flow_id)[8]),kind='rule') AS r,
       anyIf(splitByChar('|',flow_id)[1],kind='packet') AS cf,
       anyIf(splitByChar('|',flow_id)[1],kind='rule') AS rf
       FROM gfw_traffic_v1 WHERE kind='packet' OR (kind='rule' AND direction IN ('forward','reply'))
       GROUP BY src,dst,sport,dport,proto,direction='reply',splitByChar('|',flow_id)[7]
       HAVING countIf(kind='packet')=1 AND countIf(kind='rule')=1)
      GROUP BY proto""")
    print("Kernel timestamps",stamps)
    assert int(gaps[0]["mismatches"]) == 0
    sequences = query("""SELECT count() AS n, uniqExact(event_id) AS ids,
        min(toUInt64(splitByString('-p-',event_id)[2])) AS first_id,
        max(toUInt64(splitByString('-p-',event_id)[2])) AS last_id
        FROM gfw_traffic_v1 WHERE kind='packet' GROUP BY substring(event_id,1,32)""")
    cpus = os.getenv("GFW_AUDIT_CPUS")
    expected = len(cpus.split(",")) * int(os.getenv("GFW_AUDIT_QUEUES_PER_CPU") or "1") if cpus else 1
    assert len(sequences) == expected
    for sequence in sequences:
        assert int(sequence["first_id"]) == 1
        assert int(sequence["last_id"]) == int(sequence["n"]) == int(sequence["ids"])
    assert actual == {("rule","forward","deny","drop"): 1,
                      ("rule","forward","echo","accept"): counts["echo"] + (SCALE if ACL else 0),
                      ("rule","forward","stream","accept"): counts["stream"],
                      ("rule","reply","echo","accept"): COUNT+NATIVE,
                      ("rule","reply","stream","accept"): counts["replies"]-COUNT-NATIVE-counts["web_replies"],
                      ("rule","forward","web","accept"): counts["web"],
                      ("rule","reply","web","accept"): counts["web_replies"],
                      ("packet","original","","observed"): counts["echo"]+counts["stream"]+counts["web"]+1+SCALE+PRIMARY,
                      ("packet","reply","","observed"): counts["replies"]}
    assert int(query(f"""SELECT count() AS n FROM gfw_traffic_v1 WHERE kind='rule'
        AND rule='echo' AND direction='reply' AND src='198.51.100.2' AND dst='192.0.2.2'
        AND sport={PORT} AND splitByChar('|',flow_id)[1]!=''""")[0]["n"]) == COUNT+NATIVE
    assert int(query("""SELECT count() AS n FROM gfw_traffic_v1 WHERE kind='rule'
        AND direction='nat' AND action='masquerade' AND nat=1""")[0]["n"]) > 0

    if TRACE:
        required=int(os.environ["GFW_PATH"]!="linux")
        wide=required
        # No aggregate cancellation: exactly one serial, one real matched
        # rule and (if enabled) one VPP egress per witness, per direction.
        trace=query(f"""SELECT count() AS witnesses,uniqExact(packet_id) AS unique_packets,
                  countIf(p!=1 OR results!=1 OR exits!={required} OR flows!=1 OR flow='' OR hints!=1 OR width!=32) AS bad
              FROM (SELECT if(dport={PORT},sport,dport) AS witness, sport={PORT} AS reverse,
                  anyIf(event_id,kind='packet') AS packet_id,
                  countIf(kind='packet' AND direction=if(reverse,'reply','original')) AS p,
                  countIf(kind='rule' AND direction=if(reverse,'reply','forward')
                         AND rule='echo' AND action='accept') AS results,
                  countIf(kind='vpp' AND direction=if(reverse,'lan','wan') AND action='egress') AS exits,
                  uniqExactIf(splitByChar('|',flow_id)[1],kind!='vpp') AS flows,
                  anyIf(splitByChar('|',flow_id)[1],kind='packet') AS flow,
                  uniqExactIf(splitByChar('|',flow_id)[7],kind!='vpp' OR {wide}) AS hints,
                  minIf(length(splitByChar('|',flow_id)[7]),kind!='vpp' OR {wide}) AS width
                FROM gfw_traffic_v1 WHERE proto=17 AND
                    ((sport={PORT} AND dport BETWEEN 20000 AND 39999) OR
                     (dport={PORT} AND sport BETWEEN 20000 AND 39999))
                  AND (kind IN ('vpp','packet') OR (kind='rule' AND direction IN ('forward','reply')))
                GROUP BY witness,reverse)""")[0]
        print("Per-packet path",trace)
        assert int(trace['witnesses'])==int(trace['unique_packets'])==2*COUNT and int(trace['bad'])==0
    if DNS:
        # nDPI records the decision once per conntrack flow, even if a cached
        # decision covers multiple requests. Match every packet to its flow.
        coverage = query("""SELECT count() AS flows, sum(p) AS packets,
              countIf(id='' OR p=0 OR decisions!=1 OR NOT has(hints,trigger_hint) OR width!=32) AS bad
            FROM (
              SELECT splitByChar('|',flow_id)[1] AS id,
                     countIf(kind='packet') AS p,
                     groupUniqArrayIf(splitByChar('|',flow_id)[7],kind='packet') AS hints,
                     anyIf(splitByChar('|',flow_id)[7],kind='l7') AS trigger_hint,
                     min(length(splitByChar('|',flow_id)[7])) AS width,
                     countIf(kind='l7' AND splitByChar('|',flow_id)[3]='DNS' AND action='log') AS decisions
              FROM gfw_traffic_v1 WHERE proto=17 AND dport=53
                AND ((kind='packet' AND direction='original') OR (kind='l7' AND rule='echo'))
              GROUP BY id
            )""")[0]
        print("DNS coverage", coverage)
        assert int(coverage["packets"]) == COUNT+2*NATIVE and int(coverage["bad"]) == 0


if __name__ == "__main__":
    {"server": server, "client": client, "native": native, "verify": verify}[sys.argv[1]]()
