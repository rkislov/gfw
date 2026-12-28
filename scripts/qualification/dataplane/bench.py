"""Fixed local clients. One TCP connection, 200 samples and 32 MiB per mode."""
import json
import os
import pathlib
import socket
import sys
import time

DEST = ("198.51.100.2", 8443)
SIZE = 32 * 1024 * 1024
COUNT = 200

def receive(conn, length):
    while length:
        data = conn.recv(min(65536, length))
        if not data:
            raise EOFError("short transfer")
        length -= len(data)

def serve():
    with socket.create_server(DEST) as server:
        server.settimeout(12)
        pathlib.Path("/run/bench.ready").touch()
        with server.accept()[0] as c:
            if len(sys.argv) == 3:
                remote = c.getpeername()[0]
                if remote != sys.argv[2]:
                    raise SystemExit("unexpected NAT address " + remote)
                print(json.dumps({"observed_source":remote}), flush=True)
            c.settimeout(10)
            for _ in range(COUNT + 5):
                receive(c, 64)
                c.sendall(b"1")
            receive(c, SIZE)
            c.sendall(b"1")

def client(mode):
    with socket.create_connection(DEST, timeout=6) as c:
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        samples = []
        for i in range(COUNT + 5):
            start = time.monotonic_ns()
            c.sendall(bytes(64))
            receive(c, 1)
            if i >= 5:
                samples.append(time.monotonic_ns() - start)
        samples.sort()
        block = bytes(65536)
        start = time.monotonic_ns()
        for _ in range(SIZE // len(block)):
            c.sendall(block)
        receive(c, 1)
        elapsed = time.monotonic_ns() - start
        print(json.dumps(dict(engine=mode, bytes=SIZE, requests=COUNT,
                              p50_us=samples[99]/1000, p95_us=samples[189]/1000,
                              p99_us=samples[197]/1000, mbps=round(SIZE*8000/elapsed, 2))))

if __name__ == "__main__":
    if sys.argv[1] == "server":
        serve()
    elif sys.argv[1] == "client":
        client(sys.argv[2])
    elif sys.argv[1] == "counters":
        counters = {obj["counter"]["name"]: obj["counter"]["packets"]
                    for obj in json.load(sys.stdin)["nftables"] if "counter" in obj}
        hits = counters["gfw_flow_before"] - counters["gfw_flow_after"]
        if hits <= 0:
            raise SystemExit("flowtable: no accelerated packets")
        print(json.dumps({"engine":"flow","accelerated_packets":hits}))
    elif sys.argv[1] == "profile":
        profile = json.loads(pathlib.Path("profile.json").read_text())
        profile.update(engine=sys.argv[2], mirror=False, cpu=int(os.environ["GFW_BENCH_CPUS"].split(",")[0]))
        profile["policy"]["rules"][0].update(id="bench", protocol="tcp", destination_port=8443)
        print(json.dumps(profile))
