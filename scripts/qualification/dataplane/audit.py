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
SCALE = 2000 if PROFILE in ("dns", "udp") else 0
ACL = int(os.getenv("GFW_ACL_SIZE") or 0)
if ACL:
    SCALE = ACL - 1
COUNT = 20000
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
    seen = set()
    for seq in range(COUNT):
        ready, _, _ = select.select(listeners, [], [], 90 if ACL and seq == 0 else 15)
        assert ready == listeners[:1], ("missing or prohibited packet", seq)
        data, peer = ready[0].recvfrom(1500)
        assert peer[0] == "198.51.100.1"
        n = number(data)
        seen.add(n)
        ready[0].sendto(datagram(n, True), peer)
    assert seen == set(range(COUNT))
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
        with web.accept()[0] as conn:
            conn.settimeout(0.6)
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


def client():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(2)
        s.sendto(b"deny", (WAN, 9001))
        s.sendto(b"audit-deny", (WAN, 9002))
        for idx in range(SCALE):
            s.sendto(b"blocked-rule-probe", (WAN if idx < 50000 else "198.51.100.3", 10000 + idx % 50000))
            if idx % 16 == 15:
                time.sleep(.007)
        sockets = []
        start = time.monotonic()
        for base in range(0, COUNT, WINDOW):
            sender = s
            if SCALE:
                # Keep each source port bound until the last window completes.
                sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sockets.append(sender)
                sender.settimeout(6)
            pending = set(range(base, min(COUNT, base + WINDOW)))
            # Send all IDs, including 0x0400, in a fixed order. With 0x0400
            # first, Suricata 8.0.3 detects DCE/RPC on this DNS flow.
            for n in sorted(pending, reverse=True):
                sender.sendto(datagram(n), (WAN, PORT))
            while pending:
                try:
                    reply, addr = sender.recvfrom(1500)
                except TimeoutError as exc:
                    raise AssertionError(("missing replies", base, sorted(pending))) from exc
                assert addr == (WAN, PORT)
                pending.remove(number(reply, True))
        for sender in sockets:
            sender.close()
        print("IPv4 sizes", SIZES if not DNS else (540,))
        print("echoes", COUNT, "elapsed_s", round(time.monotonic() - start, 3))

    with socket.create_connection((WAN, 8443), timeout=6) as conn:
        conn.sendall(PAYLOAD)
        conn.shutdown(socket.SHUT_WR)
        assert conn.recv(2, socket.MSG_WAITALL) == b"ok"


    for probe in ("clean", "file", "blocked"):
        with socket.create_connection((WAN, 8080), timeout=3) as conn:
            host = b"blocked.example" if probe == "blocked" else b"safe.example"
            conn.sendall(b"GET /sample.bin HTTP/1.1\r\nHost: " + host + b"\r\nConnection: close\r\n\r\n")
            conn.settimeout(.75)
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


def verify():
    nft = json.loads(subprocess.check_output(["nft", "-j", "list", "table", "inet", "lab_ips"]))
    counts = {}
    for entry in nft["nftables"]:
        rule = entry.get("rule", {})
        if "comment" in rule:
            counts[rule["comment"]] = next(x["counter"]["packets"] for x in rule["expr"] if "counter" in x)
    print("independent counters", counts)
    assert counts["default_syn"] == 1 and counts["sdwan_syn"] == 2, "SD-WAN selection"
    assert counts["echo"] == COUNT + 1 and counts["denied"] == 1
    assert counts["stream"] > 0 and counts["replies"] > COUNT
    assert counts["inspected"] == counts["stream"] + counts["echo"] + (SCALE if ACL else 0) + counts["replies"] - counts["web_replies"]
    assert 0 < counts["files"] < counts["web"] + counts["web_replies"]
    assert counts["delivered"] < counts["inspected"] + counts["files"] - 1
    def query(sql):
        with urllib.request.urlopen("http://127.0.0.1:8123/", (sql+" FORMAT JSONEachRow").encode(), timeout=6) as response:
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
         ((direction='reply' AND rule='pass-lan') OR (direction='original' AND rule='pass-wan' AND dport<10000))""")[0]["n"]) == 2*COUNT+2
    if os.environ["GFW_PATH"] != "linux":
        # Post-ACL, post-NAT VPP output. Ignore local IPv6 control traffic.
        output = query("""SELECT direction, count() AS n, uniqExact(event_id) AS ids,
            countIf((direction='wan' AND (src!='198.51.100.1' OR dst NOT IN ('198.51.100.2','198.51.100.3'))) OR
                    (direction='lan' AND (dst!='192.0.2.2' OR src!='198.51.100.2'))) AS wrong,
            countIf(proto=17 AND direction='wan' AND dport IN (9001,9002)) AS forbidden
            FROM gfw_traffic_v1 WHERE kind='vpp' AND action='egress' AND proto IN (6,17)
            GROUP BY direction""")
        print("VPP egress", output)
        assert all(r["n"] == r["ids"] and not int(r["wrong"]) and not int(r["forbidden"]) for r in output)
        dropped = SCALE-SCALE//32 if ACL else 0
        assert {r["direction"]: int(r["n"]) for r in output} == {
            "wan": counts["tx_wan"]-dropped, "lan": counts["tx_lan"]}
    rows = query("""SELECT kind, direction, if(kind='packet','',rule) AS matched,action,count() AS n,uniqExact(event_id) AS ids
             FROM gfw_traffic_v1 WHERE kind='packet' OR (kind='rule' AND direction IN ('forward','reply'))
             GROUP BY kind,direction,matched,action""")
    for r in rows:
        r["rule"] = r.pop("matched")
    if ACL:
        assert not any(r["rule"].startswith("scale") for r in rows)
    checks = [r for r in rows if r["rule"].startswith("scale")]
    rows = [r for r in rows if not r["rule"].startswith("scale")]
    assert len(checks) == (0 if ACL else counts["scale"]) and counts["scale"] == SCALE
    assert {r["rule"] for r in checks} == {f"scale{i:04d}" for i in range(0 if ACL else SCALE)}
    assert all(int(r["n"]) == 1 and r["action"] == "drop" for r in checks)
    if not ACL:
        print("verified deny rules", len(checks))
    assert all(r["n"] == r["ids"] for r in rows)
    actual = {(r["kind"],r["direction"],r["rule"],r["action"]): int(r["n"]) for r in rows}
    print("ClickHouse", actual)
    assert int(query("SELECT count() AS n FROM gfw_traffic_v1 WHERE kind='l7' AND rule='web' AND action='drop'")[0]["n"]) == 1
    # In this topology Masquerade runs after FORWARD. Every observed tuple
    # must therefore have a firewall result on the same side of the NAT.
    gaps = query("""SELECT count() AS mismatches FROM (
        SELECT src,dst,sport,dport,proto,direction='reply' AS reverse,
               countIf(kind='packet') AS observed, countIf(kind='rule') AS decisions
        FROM gfw_traffic_v1
        WHERE kind='packet' OR (kind='rule' AND direction IN ('forward','reply'))
        GROUP BY src,dst,sport,dport,proto,reverse
        HAVING observed != decisions)""")
    print("Firewall tuple mismatches", gaps)
    assert int(gaps[0]["mismatches"]) == 0
    sequence = query("""SELECT count() AS n, uniqExact(event_id) AS ids,
        min(toUInt64(splitByString('-p-',event_id)[2])) AS first_id,
        max(toUInt64(splitByString('-p-',event_id)[2])) AS last_id
        FROM gfw_traffic_v1 WHERE kind='packet'""")[0]
    assert int(sequence["first_id"]) == 1
    assert int(sequence["last_id"]) == int(sequence["n"]) == int(sequence["ids"])
    assert actual == {("rule","forward","deny","drop"): 1,
                      ("rule","forward","echo","accept"): counts["echo"] + (SCALE if ACL else 0),
                      ("rule","forward","stream","accept"): counts["stream"],
                      ("rule","reply","echo","accept"): COUNT,
                      ("rule","reply","stream","accept"): counts["replies"]-COUNT-counts["web_replies"],
                      ("rule","forward","web","accept"): counts["web"],
                      ("rule","reply","web","accept"): counts["web_replies"],
                      ("packet","original","","observed"): counts["echo"]+counts["stream"]+counts["web"]+1+SCALE,
                      ("packet","reply","","observed"): counts["replies"]}
    assert int(query(f"""SELECT count() AS n FROM gfw_traffic_v1 WHERE kind='rule'
        AND rule='echo' AND direction='reply' AND src='198.51.100.2' AND dst='192.0.2.2'
        AND sport={PORT} AND flow_id!=''""")[0]["n"]) == COUNT
    assert int(query("""SELECT count() AS n FROM gfw_traffic_v1 WHERE kind='rule'
        AND direction='nat' AND action='masquerade' AND nat=1""")[0]["n"]) > 0

    if DNS:
        # nDPI records the decision once per conntrack flow, even if a cached
        # decision covers multiple requests. Match every packet to its flow.
        coverage = query("""SELECT count() AS flows, sum(p) AS packets,
              countIf(id='' OR p=0 OR decisions!=1) AS bad
            FROM (
              SELECT splitByChar('|',flow_id)[1] AS id,
                     countIf(kind='packet') AS p,
                     countIf(kind='l7' AND splitByChar('|',flow_id)[3]='DNS' AND action='log') AS decisions
              FROM gfw_traffic_v1 WHERE proto=17 AND dport=53
                AND ((kind='packet' AND direction='original') OR (kind='l7' AND rule='echo'))
              GROUP BY id
            )""")[0]
        print("DNS coverage", coverage)
        assert int(coverage["packets"]) == COUNT and int(coverage["bad"]) == 0


if __name__ == "__main__":
    {"server": server, "client": client, "verify": verify}[sys.argv[1]]()
