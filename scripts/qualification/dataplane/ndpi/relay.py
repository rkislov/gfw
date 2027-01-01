"""One external UDP trial for the isolated named Podman qualification lab."""
from contextlib import ExitStack
import json
import os
import re
import secrets
import selectors
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

NAME = "gfw-hp25"
STEPS = (
    "10:1", "100:5", "100:30", "250:4", "250:60",
    "350:30", "400:30", "500:2", "500:30", "750:15",
    "1000:1", "1000:5", "1000:15", "1000:30",
)
PAIR = os.getenv("GFW_LAB_PAIR", "default")
if PAIR not in ("default", "ubuntu-debian", "gateway-debian"):
    raise ValueError("unknown GFW lab pair")
TEST_PAIR = PAIR == "ubuntu-debian"
DEBIAN = PAIR in ("ubuntu-debian", "gateway-debian")
LOCAL = ("10.2.0.30" if DEBIAN else "10.2.0.36", 41236)
PEER = ("10.2.0.36" if TEST_PAIR else "10.2.0.4", 41204)
NIC = "eth2" if DEBIAN else "eth1"


def records(raw, header):
    base = struct.calcsize(header)
    while raw:
        if len(raw) < base:
            raise ValueError("short netlink header")
        length, kind, *rest = struct.unpack_from(header, raw)
        if not base <= length <= len(raw):
            raise ValueError("bad netlink length")
        yield kind, rest, raw[base:length]
        raw = raw[(length+3) & ~3:]


def netdev_get(sk, family, command, attrs, dump=False):
    # linux/{netlink,genetlink,netdev}.h. Read only. CTRL_CMD_GETFAMILY
    # followed by NETDEV_CMD_QSTATS_GET scoped to one device's queues.
    flags = 0x301 if dump else 1
    sk.send(struct.pack("=IHHIIBBH", 20+len(attrs), family, flags, command, 0,
                        command, 1, 0)+attrs)
    while True:
        data, _, status, origin = sk.recvmsg(65536)
        if origin[0] or status & socket.MSG_TRUNC:
            raise ValueError("incomplete netlink reply")
        for kind, (flags, seq, _), body in records(data, "=IHHII"):
            if seq != command or flags & 16:  # NLM_F_DUMP_INTR
                raise ValueError("interrupted netlink dump")
            if kind in (2, 3):  # NLMSG_ERROR, NLMSG_DONE
                error = struct.unpack_from("=i", body)[0]
                if error:
                    raise OSError(-error, os.strerror(-error))
                return
            if kind != family or len(body) < 4:
                raise ValueError("unexpected netlink family")
            yield {k: int.from_bytes(v, sys.byteorder) for k, _, v in records(body[4:], "=HH")
                   if len(v) in (2, 4, 8)}
        if not dump:
            return


def queue_sample():
    result = {}
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 16) as sk:
        sk.settimeout(1)
        family, = netdev_get(sk, 16, 3, struct.pack("=HH8s", 11, 2, b"netdev\0"))
        index = socket.if_nametoindex(NIC)
        attrs = struct.pack("=HHIHHI", 8, 1, index, 8, 4, 1)
        for row in netdev_get(sk, family[1], 12, attrs, True):
            if row[1] != index or row[2] not in (0, 1):
                raise ValueError("unexpected queue")
            name = ("rx", "tx")[row[2]] + str(row[3])
            if name in result:
                raise ValueError("duplicate queue")
            result[name] = row[8+2*row[2]]
            if row[2] and 33 in row and 34 in row:
                result[name+"_stop"], result[name+"_wake"] = row[33], row[34]
    if not all(any(k.startswith(prefix) for k in result) for prefix in ("rx", "tx")):
        raise ValueError(f"missing {NIC} queue statistics")
    return result


def cpu_sample(lines):
    # Per-vCPU USER_HZ fields through steal. Guest time is already in
    # user/nice. Never interpret a missing steal counter as a zero sample.
    stats = {}
    for line in lines:
        cols = line.split()
        if not cols or not re.fullmatch(r"cpu[0-9]+", cols[0]):
            continue
        ticks = list(map(int, cols[1:9]))
        if len(ticks) != 8 or min(ticks) < 0:
            raise ValueError("incomplete CPU accounting")
        cpu = int(cols[0][3:])
        if f"ticks{cpu}" in stats:
            raise ValueError("duplicate CPU")
        stats[f"ticks{cpu}"] = sum(ticks)
        stats[f"steal{cpu}"] = ticks[7]
    if not stats:
        raise ValueError("missing CPU statistics")
    return stats


def kernel_sample():
    # Read in the host namespace where the outer UDP socket lives. softnet
    # includes the inner veth queues as well as unrelated host activity.
    cpus = {}
    for line in Path("/proc/net/softnet_stat").read_text().splitlines():
        fields = [int(x, 16) for x in line.split()]
        cpus[fields[12]] = fields[:3]
    udp = [line.split()[1:] for line in Path("/proc/net/snmp").read_text().splitlines()
           if line.startswith("Udp:")]
    stats = dict(zip(udp[0], map(int, udp[1])))
    counters = {field: stats[field] for field in ("RcvbufErrors", "SndbufErrors", "InErrors")}
    for field in ("rx_dropped", "tx_dropped", "rx_errors", "tx_errors",
                  "rx_packets", "tx_packets", "rx_bytes", "tx_bytes"):
        counters[field] = int((Path("/sys/class/net") / NIC / "statistics" / field).read_text())
    raw = subprocess.check_output(["/usr/sbin/tc", "-j", "-s", "qdisc", "show", "dev", NIC],
                                  timeout=3)
    root, = (r for r in json.loads(raw) if r.get("root"))
    for key in ("drops", "requeues", "packets"):
        counters["qdisc_"+key] = int(root[key])
    if os.environ.get("GFW_VIRTIO_STATS") == "1":
        counters.update(queue_sample())
        counters.update(cpu_sample(Path("/proc/stat").read_text().splitlines()))
    return cpus, counters


def kernel_delta(before, after):
    a, first = before
    b, last = after
    if a.keys() != b.keys() or first.keys() != last.keys() or any(last[k] < v for k, v in first.items()):
        raise ValueError("host counters changed or reset")
    changes = {i: [(y-x) % (1 << 32) for x, y in zip(a[i], b[i])] for i in a}
    fields = [f"{k}={last[k]-v}" for k, v in first.items()]
    for i, key in enumerate(("processed", "dropped", "squeeze")):
        fields.append(key + "=" + ",".join(f"{cpu}:{row[i]}" for cpu, row in changes.items()))
    return " ".join(fields)


def container():
    # Pin all later execs to the inspected instance, even if its name is reused.
    raw = subprocess.check_output(["podman", "container", "inspect", NAME], timeout=10)
    info, = json.loads(raw)
    cid = info["Id"]
    env = dict(item.split("=", 1) for item in info["Config"]["Env"] if "=" in item)
    if (info["Name"].lstrip("/") != NAME or not re.fullmatch("[0-9a-f]{64}", cid)
            or not info["State"]["Running"] or env.get("GFW_DIRECT_LAB") != "1"
            or env.get("GFW_LAB_REMOTE") != "1" or env.get("GFW_AUDIT_LAB") != "isolated"):
        raise ValueError("not a running external GFW lab")
    native = env.get("GFW_LAB_NATIVE") == "1"
    if native and env.get("GFW_LAB_TX_WORKER") in {"wan", "both"} and env.get("GFW_LAB_PAIR", "0") != "0":
        if not (DEBIAN and env.get("GFW_LAB_PAIR") == env.get("GFW_LAB_L7_COMPARE") == "1"
                and env.get("GFW_LAB_HOST") == "8" and env.get("GFW_LAB_URI") == "1"
                and env.get("GFW_LAB_WAL_SPREAD") == "storage"):
            raise ValueError("unexpected combined VPP worker profile")
    if native and (env.get("GFW_LAB_IDENTITY") != "1" or env.get("GFW_LAB_WAL") != "sendfile"
                   or not (env.get("GFW_LAB_TX_WORKER") in {"wan", "both"} or
                           (DEBIAN and env.get("GFW_LAB_TX_WORKER") == "off"
                            and env.get("GFW_LAB_PAIR") == env.get("GFW_LAB_L7_COMPARE") == "1"))):
        raise ValueError("unexpected native packet path")
    return cid, native


# Exclusively reserve a stage before opening the host socket. A killed or
# unsuccessful run may not be repeated against an already populated ledger.
RESERVE = """
from pathlib import Path
import sys
tmp = Path('/tmp')
step, *allowed = sys.argv[1:]
plan = (tmp / 'external-ready').read_text('ascii').splitlines()
if not plan or plan != [s for s in allowed if s in plan] or step not in plan:
    raise SystemExit('invalid external stage list')
if any((tmp / ('external-' + marker)).exists() for marker in ('fail', 'done')):
    raise SystemExit('external run has ended')
index = plan.index(step) + 1
if set(tmp.glob('external-*.ok')) != {tmp / f'external-{n}.ok' for n in range(1, index)}:
    raise SystemExit('out-of-order external stage')
(tmp / f'external-{index}.started').touch(mode=0o600, exist_ok=False)
print(index, len(plan))
"""


def trial(cid, mbps, seconds, native):
    tag = secrets.token_hex(4)
    lanes = os.environ.get("GFW_OUTER_FLOWS", "1")
    if lanes != "1" and (lanes != "4" or not native):
        raise ValueError("invalid number of external flows")
    if DEBIAN and (not native or socket.gethostname() != "dlpgw2"):
        raise ValueError("expected Debian test VM and native engine")
    cmd = ["podman", "exec", "--preserve-fds="+lanes, "-e", "GFW_OUTER_FLOWS="+lanes,
           "-e", "GFW_RATE_PAIR=" + PAIR,
           "-e", "GFW_RATE_RELAY=" + tag, "-e", "GFW_RATE_RX_CPU=6" if native else "GFW_RATE_RX_CPU=2",
           "-e", "GFW_RATE_CPUS=1,7" if native else "GFW_RATE_CPUS=1,3", "-e", "GFW_RATE_MAPS=1",
           cid, "/tmp/rate", mbps, seconds]
    with ExitStack() as stack:
        sockets = []
        for lane in range(int(lanes)):
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            if sock.fileno() != 3+lane:
                raise RuntimeError("unexpected inherited descriptors")
            sock.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_RCVBUFFORCE", 33),
                            (256 << 20)//int(lanes))
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, (256 << 10)//int(lanes))
            # Reserve the one lab port exclusively before joining more
            # connected sockets. Never accept arbitrary sender addresses.
            if lane:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(LOCAL)
            sock.connect((PEER[0], PEER[1]+lane))
            if not lane and lanes != "1":
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sockets.append(sock)
        for sock in sockets:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, pass_fds=tuple(s.fileno() for s in sockets))
    # stdout and stderr must stay separate. Only rate's explicit marker
    # authorizes the other VM to start sending to the already bound socket.
    ready = False
    output = bytearray()
    err = bytearray()
    timing = bytearray()
    deadline = time.monotonic() + 20
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stderr, selectors.EVENT_READ)
            sel.register(proc.stdout, selectors.EVENT_READ)
            while sel.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("rate relay timed out")
                for key, _ in sel.select(remaining):
                    chunk = os.read(key.fd, 8192)
                    if not chunk:
                        sel.unregister(key.fd)
                        continue
                    if key.fileobj is proc.stdout:
                        output.extend(chunk)
                    else:
                        err.extend(chunk)
                        while b"\n" in err:
                            line, _, err = err.partition(b"\n")
                            if line == b"RELAY_READY":
                                if ready:
                                    raise ValueError("duplicate relay readiness marker")
                                ready = True
                                deadline = time.monotonic() + int(seconds) + 100
                                print("READY", tag, flush=True)
                            else:
                                if native and line.startswith((b"RTT relay_dns ", b"window tag=")):
                                    timing.extend(line + b"\n")
                                sys.stderr.buffer.write(line + b"\n")
                    if len(err) + len(output) + len(timing) > 65536:
                        raise ValueError("oversized rate output")
            sys.stderr.buffer.write(err)
        rc = proc.wait(timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stderr.close()
        proc.stdout.close()
    line = bytes(output)
    if (not line.startswith(f"mbps={mbps} seconds={seconds} ".encode())
            or not re.fullmatch(rb"[ -~]+\n", line)
            or any(len(re.findall(rb" " + side + rb"_by_flow=\d+(?:,\d+)*(?=\s)", line)) != 1
                   for side in (b"q", b"r"))):
        raise ValueError(f"invalid rate output (exit {rc})")
    # Keep even a failed measurement intact for ClickHouse reconciliation.
    subprocess.run(["podman", "exec", "-i", cid, "sh", "-c", "cat >> /tmp/rate.log"],
                   input=line, timeout=10, check=True)
    if native:
        if (timing.count(b"RTT relay_dns ") != 1
                or timing.count(b"window tag=" + tag.encode() + b" ") != int(seconds)
                or b" tag=" + tag.encode() + b" " not in line):
            raise ValueError("missing relay identity or timing")
        subprocess.run(["podman", "exec", "-i", cid, "sh", "-c", "cat >> /tmp/relay-times"],
                       input=timing, timeout=10, check=True)
    sys.stdout.buffer.write(re.sub(rb" [qr]_by_flow=[0-9,]+", b"", line))
    sys.stdout.buffer.flush()
    if not ready or rc != 0:
        raise RuntimeError(f"rate failed (ready={ready}, exit={rc})")


def main():
    if (sys.platform != "linux" or os.geteuid() or len(sys.argv) != 4 or sys.argv[1] != NAME
            or ":".join(sys.argv[2:]) not in STEPS):
        raise SystemExit("usage: sudo python3 relay.py gfw-hp25 mbps seconds")
    cid, native = container()
    step = ":".join(sys.argv[2:])
    raw = subprocess.check_output(["podman", "exec", cid, "python3", "-I", "-c", RESERVE,
                                   step, *STEPS], timeout=10)
    try:
        n, count = map(int, raw.split())
        before = kernel_sample()
        try:
            trial(cid, *sys.argv[2:], native)
        finally:
            after = kernel_sample()
            print("kernel", step, "iface="+NIC, kernel_delta(before, after), flush=True)
        if after[1]["qdisc_drops"] != before[1]["qdisc_drops"]:
            raise RuntimeError("relay qdisc dropped traffic")
        marks = [f"/tmp/external-{n}.ok"]
        if n == count:
            marks.append("/tmp/external-done")
        subprocess.run(["podman", "exec", cid, "touch", *marks], check=True, timeout=10)
    except BaseException:
        subprocess.run(["podman", "exec", cid, "touch", "/tmp/external-fail"], timeout=10)
        raise


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        sys.exit(f"relay: {exc}")
