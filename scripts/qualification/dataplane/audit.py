"""Validate numbered UDP echoes, TCP, NAT, two blocked probes and the audit log."""
import json
import pathlib
import select
import socket
import subprocess
import sys
import time
import urllib.request

COUNT = 20000
WINDOW = 32
PAYLOAD = bytes(range(256)) * 4096
WAN = "198.51.100.2"


def server():
    listeners = []
    for port in (9000, 9001, 9002):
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
        ready, _, _ = select.select(listeners, [], [], 5)
        assert ready == listeners[:1], ("missing or prohibited packet", seq)
        data, peer = ready[0].recvfrom(1500)
        assert peer[0] == "198.51.100.1"
        seen.add(int.from_bytes(data, "big"))
        ready[0].sendto(data, peer)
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
        start = time.monotonic()
        for base in range(0, COUNT, WINDOW):
            pending = {n.to_bytes(512, "big") for n in range(base, min(COUNT, base + WINDOW))}
            for data in pending:
                s.sendto(data, (WAN, 9000))
            while pending:
                reply, addr = s.recvfrom(1500)
                assert addr == (WAN, 9000)
                pending.remove(reply)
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
    assert counts["echo"] == COUNT + 1 and counts["denied"] == 1
    assert counts["stream"] > 0 and counts["replies"] > COUNT
    assert counts["inspected"] == counts["stream"] + counts["echo"] + counts["replies"] - counts["web_replies"]
    assert 0 < counts["files"] < counts["web"] + counts["web_replies"]
    assert counts["delivered"] < counts["inspected"] + counts["files"] - 1
    def query(sql):
        with urllib.request.urlopen("http://127.0.0.1:8123/", (sql+" FORMAT JSONEachRow").encode(), timeout=6) as response:
            return [json.loads(line) for line in response]
    rows = query("""SELECT kind, direction, rule,action,count() AS n,uniqExact(event_id) AS ids
             FROM gfw_traffic_v1 WHERE kind='packet' OR (kind='rule' AND direction IN ('forward','reply'))
             GROUP BY kind,direction,rule,action""")
    assert all(r["n"] == r["ids"] for r in rows)
    actual = {(r["kind"],r["direction"],r["rule"],r["action"]): int(r["n"]) for r in rows}
    print("ClickHouse", actual)
    assert int(query("SELECT count() AS n FROM gfw_traffic_v1 WHERE kind='l7' AND rule='web' AND action='drop'")[0]["n"]) == 1
    sequence = query("""SELECT count() AS n, uniqExact(event_id) AS ids,
        min(toUInt64(splitByString('-p-',event_id)[2])) AS first_id,
        max(toUInt64(splitByString('-p-',event_id)[2])) AS last_id
        FROM gfw_traffic_v1 WHERE kind='packet'""")[0]
    assert int(sequence["first_id"]) == 1
    assert int(sequence["last_id"]) == int(sequence["n"]) == int(sequence["ids"])
    assert actual == {("rule","forward","deny","drop"): 1,
                      ("rule","forward","echo","accept"): counts["echo"],
                      ("rule","forward","stream","accept"): counts["stream"],
                      ("rule","reply","echo","accept"): COUNT,
                      ("rule","reply","stream","accept"): counts["replies"]-COUNT-counts["web_replies"],
                      ("rule","forward","web","accept"): counts["web"],
                      ("rule","reply","web","accept"): counts["web_replies"],
                      ("packet","original","","observed"): counts["echo"]+counts["stream"]+counts["web"]+1,
                      ("packet","reply","","observed"): counts["replies"]}
    assert int(query("""SELECT count() AS n FROM gfw_traffic_v1 WHERE kind='rule'
        AND rule='echo' AND direction='reply' AND src='198.51.100.2' AND dst='192.0.2.2'
        AND sport=9000 AND flow_id!=''""")[0]["n"]) == COUNT
    assert int(query("""SELECT count() AS n FROM gfw_traffic_v1 WHERE kind='rule'
        AND direction='nat' AND action='masquerade' AND nat=1""")[0]["n"]) > 0


if __name__ == "__main__":
    {"server": server, "client": client, "verify": verify}[sys.argv[1]]()
