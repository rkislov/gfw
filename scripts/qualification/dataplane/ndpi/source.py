"""One bounded external DNS round trip test between the two GFW lab peers.

Run as an ordinary user on the source VM. 'preflight' never sends UDP.
For a run pass Mbps and seconds as arguments and one lowercase 8-hex tag
on stdin. The remote lab and its readiness are managed independently.
"""
from contextlib import ExitStack
import ctypes
import json
import math
import mmap
import os
from pathlib import Path
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import time

PAIR = os.getenv("GFW_LAB_PAIR", "default")
if PAIR not in ("default", "ubuntu-debian", "gateway-debian"):
    raise ValueError("unknown GFW lab pair")
TEST_PAIR = PAIR == "ubuntu-debian"
DEBIAN = PAIR in ("ubuntu-debian", "gateway-debian")
LOCAL = ("10.2.0.36" if TEST_PAIR else "10.2.0.4", 41204)
LAB = ("10.2.0.30" if DEBIAN else "10.2.0.36", 41236)
PROFILES = {
    (10, 1), (100, 5), (250, 4), (500, 2), (1000, 1),
    (100, 30), (250, 60), (350, 30), (400, 30), (500, 30),
    (750, 15), (1000, 5), (1000, 15), (1000, 30),
}
SIZE, FLOWS, BITS, NS = 1400, 64, 1428 * 8, 1_000_000_000
WINDOW = 5 * NS
# Include all drain windows and the watchdog margin on the longest run.
WINDOWS = (max(seconds for _, seconds in PROFILES) + 68 + 4) // 5
PROM = Path("/run/gfw-metrics/gfw.prom")
NIC = Path("/sys/class/net/eth1/statistics")
LOSSES = ("audit_kernel_drops_total", "audit_nfqueue_sequence_breaks_total",
          "traffic_lost_total", "traffic_nflog_loss_signals_total")
clock = time.monotonic_ns
pack_id = struct.Struct("!H").pack_into


class GuardError(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise GuardError(reason)


def metrics():
    with PROM.open() as f:
        st = os.fstat(f.fileno())
        require(0 < st.st_size <= 4 << 20 and -1 <= time.time() - st.st_mtime <= 15,
                "stale_metrics")
        result = {}
        for line in f:
            if line.startswith("gfw_") and "{" not in line:
                key, value = line.split()
                result[key[4:]] = float(value)
    for name in LOSSES:
        require(result.get(name) == 0, name)
    require(result.get("monitor_up") == result.get("agent_metrics_up") == 1, "monitor")
    queued = result.get("traffic_queue_events", math.inf)
    require(0 <= queued <= 50000, "queue")
    return int(queued)


def qdisc():
    # mq aggregates the per-queue leaves. Counting both doubles losses.
    raw = subprocess.check_output(["/usr/sbin/tc", "-j", "-s", "qdisc", "show", "dev", "eth1"],
                                  timeout=3)
    root, = (r for r in json.loads(raw) if r.get("root"))
    queue = tuple(int(root[k]) for k in ("drops", "requeues", "packets"))
    link = tuple(int((NIC / k).read_text()) for k in ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes"))
    return queue + link


def socket_drops(inodes, rows):
    # The last column is sk_drops. Scope it to the generator sockets, as
    # system-wide InErrors can include unrelated gateway traffic.
    found = {}
    for row in rows:
        values = row.split()
        if len(values) >= 13 and values[9] in inodes:
            require(values[9] not in found, "duplicate_socket")
            found[values[9]] = int(values[-1])
    require(found.keys() == inodes, "missing_socket_stats")
    return sum(found.values())


def listening():
    ports = set()
    local_address = socket.inet_aton(LOCAL[0])[::-1].hex().upper()
    for filename in ("/proc/net/tcp", "/proc/net/tcp6"):
        if not os.path.exists(filename):
            continue
        with open(filename) as f:
            next(f)
            for line in f:
                fields = line.split()
                address, port = fields[1].split(":")
                if fields[3] == "0A" and address in ("00000000", local_address, "0" * 32):
                    ports.add(int(port, 16))
                    if 22 in ports and 8443 in ports:
                        return
    raise GuardError("ssh_or_panel_listener")


def guard(previous=None, access=False):
    counters = tuple(int((NIC / field).read_text()) for field in
                     ("tx_dropped", "tx_errors", "rx_dropped", "rx_errors"))
    require(previous is None or counters == previous, "eth1_drops_or_errors")
    # This isolated generator has no Prometheus exporter. Never use this
    # profile on the working gateway, which requires its full metric guard.
    if TEST_PAIR:
        require(socket.gethostname() == "dlpfw" and (NIC.parent / "operstate").read_text().strip() == "up",
                "lab_generator_only")
        queued = "n/a"
    else:
        queued = metrics()
    disk = os.statvfs("/")
    free = disk.f_bavail * disk.f_frsize
    require(free >= 5 << 30, "disk")
    mem = int(Path("/proc/meminfo").read_text().split("MemAvailable:")[1].split()[0])
    require(mem >= 1 << 20, "memory")
    load = os.getloadavg()[0]
    require(load <= (8 if TEST_PAIR else 3.6), "load")
    listening()
    if access:
        # Only the local panel, never a UDP or SSH probe to the other VM.
        with socket.create_connection((LOCAL[0], 8443), 0.25):
            pass
        print(f"guard=ok queue={queued} mem_mib={mem//1024} free_gib={free/(1<<30):.2f}"
              f" load1={load:.2f} txdrop={counters[0]} rxdrop={counters[2]}", flush=True)
    return counters


def dns(tag, reply):
    packet = bytearray(struct.pack("!6H", 0, 0x8180 if reply else 0x0100, 1, int(reply), 0, 1))
    packet += b"\x0800000000\x08" + tag + b"\x05audit\x07example\x00\x00\x01\x00\x01"
    if reply:
        packet += struct.pack("!HHHIH4s", 0xc00c, 1, 1, 60, 4, socket.inet_aton("192.0.2.42"))
    pad = SIZE - len(packet) - 15
    packet += b"\x00" + struct.pack("!7H", 41, SIZE, 0, 0, pad + 4, 12, pad) + bytes(pad)
    require(len(packet) == SIZE, "payload")
    return packet


def stamp(packet, seq):
    pack_id(packet, 0, (seq // FLOWS) & 65535)
    packet[13:21] = b"%08x" % seq


# One writer per field, except for stop which is a one-way latch. No packet
# content, tags or credentials cross this anonymous shared mapping.
class State(ctypes.Structure):
    _fields_ = [(k, ctypes.c_uint64) for k in (
        "stop", "armed", "checked", "start", "finish", "sent", "received", "last",
        "live", "duplicates", "invalid", "unexpected", "done")] + [
        ("windows", ctypes.c_uint64 * WINDOWS)] + [(k, ctypes.c_uint64) for k in (
            "tx_calls", "rx_calls", "waits", "limited", "max_gap", "credit", "tick",
            "quiet", "highest", "rx_cpu")]


def native_mode(lanes, profile=None):
    value = os.getenv("GFW_SOURCE_NATIVE", "0")
    if value == "0":
        return False
    require(value == "1" and PAIR == "gateway-debian" and lanes == 4
            and os.getenv("GFW_SOURCE_PACED") == "1" and os.getenv("GFW_SOURCE_GSO", "0") == "0"
            and profile in (None, (100, 5), (500, 2), (1000, 5), (1000, 30)), "native_profile")
    return True


class Native:
    """Keep control, signal handling, preflight and independent counters in Python."""
    def __init__(self, sockets, profile):
        self.lib = ctypes.CDLL(str(Path(__file__).with_name("source-native.so")), use_errno=True)
        uint = ctypes.c_uint
        fds = ctypes.POINTER(ctypes.c_int)
        common = [ctypes.POINTER(State), fds, ctypes.c_void_p]
        self.lib.gfw_check.argtypes = [ctypes.c_size_t, fds, uint, uint]
        self.lib.gfw_tx.argtypes = common + [uint, uint]
        self.lib.gfw_rx.argtypes = common + [ctypes.c_void_p, uint]
        self.fds = (ctypes.c_int * 4)(*(sock.fileno() for sock in sockets))
        require(self.lib.gfw_check(ctypes.sizeof(State), self.fds if profile else None,
                                   *(profile or (0, 0))) == 0, "native_endpoints_or_abi")

    def receive(self, state, tag, count, parent):
        os.sched_setaffinity(0, {2})
        expected = (ctypes.c_ubyte * SIZE).from_buffer(dns(tag, True))
        seen = (ctypes.c_ubyte * count)()
        start = time.process_time_ns()
        state.armed = 1
        while os.getppid() == parent:
            more = self.lib.gfw_rx(ctypes.byref(state), self.fds, expected, seen, count)
            require(more >= 0, "native_receive")
            if not more:
                break
        if state.highest > state.sent:
            state.unexpected = sum(memoryview(seen).cast("B")[state.sent:])
        state.rx_cpu = (time.process_time_ns() - start) // 1000
        state.done = clock()

    def transmit(self, state, payload, rate, seconds):
        packet = (ctypes.c_ubyte * SIZE).from_buffer(payload)
        while True:
            more = self.lib.gfw_tx(ctypes.byref(state), self.fds, packet, rate, seconds)
            require(more >= 0, "native_send")
            if not more:
                return


def watch(state, baseline, parent):
    os.sched_setaffinity(0, {3})
    while not state.done and os.getppid() == parent:
        guard(baseline)
        state.checked = clock()
        time.sleep(0.20)


def receive(state, sockets, tag, count, parent):
    os.sched_setaffinity(0, {2})
    expected = dns(tag, True)
    # One extra byte detects oversize datagrams. Compare the entire reusable
    # buffer, including the zero sentinel, without copying 1400 bytes per ID.
    expected.append(0)
    packet = bytearray(SIZE + 1)
    readers = [s.recv_into for s in sockets]
    pending = []
    mask = len(sockets)-1
    seen = bytearray(count)
    windows = [0] * WINDOWS
    hits = highest = last = live = 0
    quiet = 0
    state.armed = 1
    while os.getppid() == parent:
        now = clock()
        end = state.finish
        if end:
            if hits >= state.sent and not quiet:
                quiet = now + NS // 10
            if (quiet and now >= quiet) or now >= end + (2 if state.stop else 60) * NS:
                break
        elif state.start and now - (state.last or state.start) > NS:
            state.stop = 1
        if mask:
            if not pending:
                pending = select.select(sockets, [], [], 0.01)[0]
                if not pending:
                    continue
            lane = sockets.index(pending.pop())
        else:
            lane = 0
        read = readers[lane]
        for i in range(64):
            try:
                size = read(packet)
            except BlockingIOError:
                if not i and not mask:
                    select.select(sockets, [], [], 0.01)
                break
            at = clock()
            if size != SIZE or not state.start or at <= state.start:
                packet[-1] = 0
                state.invalid += 1
                state.stop = 1
                continue
            try:
                seq = int(packet[13:21], 16)
            except ValueError:
                seq = -1
            if 0 <= seq < count:
                stamp(expected, seq)
            if seq < 0 or seq >= count or packet != expected or ((seq >> 4) & mask) != lane:
                state.invalid += 1
                state.stop = 1
            elif seen[seq]:
                state.duplicates += 1
                state.stop = 1
            else:
                seen[seq] = 1
                hits += 1
                if seq >= highest:
                    highest = seq + 1
                last = at
                # Attribute to the userspace receive time. A batch that
                # straddles the sender's stop or a 5 s boundary is split.
                finish = state.finish
                if not finish or at <= finish:
                    live += 1
                windows[(at - state.start - 1) // WINDOW] += 1
        if hits > state.received:
            state.last = last
            state.received = hits
            state.live = live
    # Successful sends always form a contiguous prefix. A forged future
    # sequence can never fill the hole left by a missing earlier reply.
    if highest > state.sent:
        state.unexpected = sum(seen[state.sent:])
    state.windows[:] = windows
    state.done = clock()


# Cap catch-up at two batches (about 183 us at 1 Gbit/s). A single
# batch leaves too little credit to recover from ordinary scheduling jitter.
BURST_PACKETS = 8
MAX_CREDIT = 2 * BURST_PACKETS * BITS * 1000


def pacing_credit(credit, elapsed, rate):
    # Units of 1/1000 bit. Bound the catch-up after a descheduled vCPU
    # without changing the offered packet count or the absolute deadline.
    # The extra 10% is only available to repay accumulated lag.
    return min(MAX_CREDIT, credit + elapsed * rate * 11 // 10)


def segmented_send(sock, payloads, sent, n):
    # One atomic send, one pacing burst at most. Preserve
    # the exact sequence and never move a packet to another connected lane.
    require(1 <= n <= min(len(payloads), BURST_PACKETS) and sent//16 == (sent+n-1)//16,
            "invalid_gso_group")
    for i in range(n):
        stamp(payloads[i], sent+i)
    control = [(socket.IPPROTO_UDP, getattr(socket, "UDP_SEGMENT", 103), struct.pack("=H", SIZE))]
    require(sock.sendmsg(payloads[:n], control) == SIZE*n, "short_gso_send")


def source_group(rate, seconds, lanes):
    value = os.getenv("GFW_SOURCE_GSO", "0")
    require(value == "0" or (value in ("4", "8", "auto") and PAIR == "gateway-debian" and lanes == 4
                             and rate == 1000 and seconds in (5, 30)
                             and os.getenv("GFW_SOURCE_PACED") == "1"), "gso_profile")
    return value if value == "auto" else int(value)


def combine_groups(sent, due):
    # Two four-packet groups may share one send only if both are
    # already due and belong to the same connected socket.
    return due-sent >= BURST_PACKETS and sent % 16 <= 16-BURST_PACKETS


def transmit(state, sockets, tag, rate, seconds, count, group, native=None):
    payload = dns(tag, False)
    send = [s.send for s in sockets]
    mask = len(send)-1
    paced = os.environ.get("GFW_SOURCE_PACED") == "1"
    adaptive = group == "auto"
    width = 4 if adaptive else group
    batch = [bytearray(payload) for _ in range(8 if adaptive else width)]
    calls = merged = 0
    if paced:
        # Only the pacing thread, after fork. Watchdog and receiver keep
        # their original kernel timer slack. No scheduler priority change.
        libc = ctypes.CDLL(None, use_errno=True)
        old_slack = libc.prctl(30, 0, 0, 0, 0)  # PR_GET_TIMERSLACK
        require(old_slack > 0 and libc.prctl(29, min(old_slack, 5000), 0, 0, 0) == 0,
                "timer_slack")
        slack = libc.prctl(30, 0, 0, 0, 0)
        require(slack == min(old_slack, 5000), "timer_slack_readback")
    start = clock()
    if not native:
        state.start = start
    cpu_start = time.process_time_ns()
    # Allow one scheduling stall at the very end. Keep the packet limit
    # fixed and include the actual overrun in the reported sending rate.
    deadline = start + seconds * NS + NS // 100
    sent = waits = 0
    last, credit, limited, max_gap = start, MAX_CREDIT, 0, 0
    try:
        if native:
            native.transmit(state, payload, rate, seconds)
            return
        while sent < count and not state.stop:
            now = clock()
            if now >= deadline or now - state.checked > NS // 2 or now - (state.last or start) > NS:
                state.stop = 1
                break
            due = min(count, sent + BURST_PACKETS, 1 + (now - start) * rate // (BITS * 1000))
            if paced:
                max_gap = max(max_gap, now-last)
                credit = pacing_credit(credit, now-last, rate)
                last = now
                cap = sent + credit // (BITS * 1000)
                if cap < due:
                    limited += 1
                    due = cap
            # Wait until even the LAST packet of a group is due. No extra
            # credit, burst tolerance, rate or time is granted to GSO.
            n = min(width, count-sent) if batch else 1
            if due < sent+n:
                delay = start + (sent+n-1) * BITS * 1000 // rate - now
                if paced:
                    delay = max(delay, (n * BITS * 1000-credit) * 10 // (11*rate))
                if delay > 90_000:
                    time.sleep((delay - 40_000) / NS)
                elif delay > 7_000:
                    # Give shared VM CPUs time back between short bursts.
                    # Recompute the absolute schedule on each wake-up.
                    time.sleep(delay / (2 * NS))
                continue
            if adaptive and combine_groups(sent, due):
                n = BURST_PACKETS
            while sent+n <= due and not state.stop:
                try:
                    lane = (sent >> 4) & mask
                    if batch:
                        segmented_send(sockets[lane], batch, sent, n)
                    else:
                        stamp(payload, sent)
                        require(send[lane](payload) == SIZE, "short_send")
                except BlockingIOError:
                    # The kernel has accepted no bytes. Re-check the guard
                    # and the hard deadline before offering this ID again.
                    waits += 1
                    select.select([], [sockets[lane]], [], 0.001)
                    break
                sent += n
                calls += 1
                if adaptive and n == BURST_PACKETS:
                    merged += 1
                if paced:
                    credit -= n * BITS * 1000
    finally:
        if native:
            waits, limited, max_gap = state.waits, state.limited, state.max_gap
        else:
            state.sent = sent
        if not state.finish:
            state.finish = clock()
        cpu_us = (time.process_time_ns()-cpu_start)//1000
        if paced:
            require(libc.prctl(29, old_slack, 0, 0, 0) == 0, "timer_slack_restore")
            print(f"pacing slack_ns={slack} old_ns={old_slack} limited={limited} max_gap_us={max_gap//1000}",
                  flush=True)
        print(f"socket_waits={waits} sndbuf={sockets[0].getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF)}",
              flush=True)
        if native:
            print(f"source_native datagrams={state.sent} tx_calls={state.tx_calls} tx_cpu_us={cpu_us}", flush=True)
        if batch:
            detail = f" merged={merged}" if adaptive else ""
            print(f"source_gso group={group} datagrams={sent} calls={calls} cpu_us={cpu_us}{detail}", flush=True)


def report_windows(state, duration_ns):
    # Defer output until the receiver has stopped. A slow SSH client must
    # never block the hot receive loop. Include empty and partial windows.
    for index, start_ns in enumerate(range(0, duration_ns, WINDOW)):
        width = min(WINDOW, duration_ns - start_ns)
        unique = state.windows[index]
        print(f"rx_window={index+1} from_ms={start_ns/1e6:.3f} window_ms={width/1e6:.3f}"
              f" unique={unique} window_mbps={unique * BITS * 1000 / width:.3f}", flush=True)


def run(sockets, baseline, tag, rate, seconds, native=None):
    group = source_group(rate, seconds, len(sockets))
    count = rate * seconds * 1_000_000 // BITS
    require((rate, seconds) in PROFILES and count <= FLOWS * 65536, "unsupported_profile")
    state = State.from_buffer(mmap.mmap(-1, ctypes.sizeof(State)))
    parent = os.getpid()
    children = []

    def stop(*_):
        state.stop = 1

    for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, stop)
    signal.alarm(seconds + 68)
    try:
        receiver = (native.receive, (tag, count)) if native else (receive, (sockets, tag, count))
        for target, args in ((watch, (baseline,)), receiver):
            pid = os.fork()
            if not pid:
                try:
                    signal.alarm(seconds + 66)
                    target(state, *args, parent)
                except BaseException as e:
                    stop()
                    if target is not watch:
                        state.done = 1
                    print("guard=stop", type(e).__name__, str(e) if isinstance(e, GuardError) else "",
                          file=sys.stderr, flush=True)
                    os._exit(1)
                os._exit(0)
            children.append(pid)
        os.sched_setaffinity(0, {1})
        limit = clock() + NS
        while not (state.armed and state.checked):
            require(not state.stop and clock() < limit, "startup")
            time.sleep(0.001)
        try:
            transmit(state, sockets, tag, rate, seconds, count, group, native)
        except (OSError, GuardError) as error:
            stop()
            if not state.finish:
                state.finish = clock()
            print("guard=stop transmit", error, file=sys.stderr, flush=True)
        success = True
        while children:
            _, status = os.waitpid(children.pop(), 0)
            if status != 0:
                state.done = 1
                stop()
            success &= status == 0
        require(state.start > 0 and state.finish >= state.start, "no_send_interval")
        if native:
            print(f"receiver_native datagrams={state.received} rx_calls={state.rx_calls} rx_cpu_us={state.rx_cpu}",
                  flush=True)
        elapsed = max(1, state.finish - state.start)
        received = state.received - state.unexpected
        missing = state.sent - received
        # Neither the post-run guard nor the duplicate grace period is
        # delivery time. Missing responses include the actual drain timeout.
        duration = max(elapsed, state.last - state.start)
        if missing:
            duration = max(duration, state.done - state.start)
        txrate = state.sent * BITS * 1000 / elapsed
        rxrate = received * BITS * 1000 / duration
        report_windows(state, duration)
        print(f"target={rate} seconds={seconds} tag={tag.decode('ascii')} planned={count} sent={state.sent} received={received}"
              f" outer_flows={len(sockets)} missing={missing} dup={state.duplicates} invalid={state.invalid} extra={state.unexpected}"
              f" send_ms={elapsed/1e6:.3f} total_ms={duration/1e6:.3f} ip_mbps={txrate:.3f}"
              f" tx_mbps={txrate:.3f}"
              f" live_replies={state.live} live_mbps={state.live * BITS * 1000 / elapsed:.3f}"
              f" rx_mbps={rxrate:.3f} stopped={state.stop}", flush=True)
        guard(baseline, access=True)
        require(success and state.done and not state.stop and state.sent == received == count
                and sum(state.windows) == received
                and not (state.duplicates or state.invalid or state.unexpected), "incomplete_delivery")
    finally:
        state.stop = state.done = 1
        signal.alarm(0)
        for pid in children:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)


def main(args):
    require(sys.platform == "linux" and os.geteuid() != 0, "linux_non_root_required")
    require({1, 2, 3} <= os.sched_getaffinity(0), "need_cpus_1_2_3")
    os.sched_setaffinity(0, {1, 2, 3})
    if PAIR == "gateway-debian":
        require(socket.gethostname() == "dlp-gw", "expected_gateway")
    preflight = args == ["preflight"]
    if not preflight:
        require(len(args) == 2 and all(s.isascii() and s.isdecimal() for s in args), "usage_mbps_seconds")
        rate, seconds = map(int, args)
        require((rate, seconds) in PROFILES, "unsupported_profile")
        tag = sys.stdin.buffer.readline(10).removesuffix(b"\n")
        require(re.fullmatch(rb"[0-9a-f]{8}", tag), "expected_8_lowercase_hex_chars")
    lanes = os.environ.get("GFW_OUTER_FLOWS", "1")
    require(lanes in ("1", "4"), "outer_flows")
    profile = None if preflight else (rate, seconds)
    use_native = native_mode(int(lanes), profile)
    with ExitStack() as stack:
        sockets = []
        for lane in range(int(lanes)):
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind((LOCAL[0], LOCAL[1]+lane))
            sockets.append(sock)
        baseline = guard(access=True)
        if preflight:
            if use_native:
                Native(sockets, None)
            return
        for sock in sockets:
            # The gateway trial caps each private receive socket at 4 MiB
            # requested (four flows at most). Never raise host rmem_max.
            divisor = 1 if PAIR == "gateway-debian" else len(sockets)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, (4 << 20)//divisor)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, (256 << 10)//len(sockets))
            sock.setsockopt(socket.IPPROTO_IP, getattr(socket, "IP_MTU_DISCOVER", 10), 2)
            sock.connect(LAB)
            sock.setblocking(False)
        inodes = {str(os.fstat(sock.fileno()).st_ino) for sock in sockets}
        require(len(inodes) == len(sockets), "socket_identity")
        def dropped():
            return socket_drops(inodes, Path("/proc/net/udp").read_text().splitlines())
        require(dropped() == 0, "dirty_socket")
        budget = sum(sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) for sock in sockets)
        first = qdisc()
        try:
            run(sockets, baseline, tag, rate, seconds, Native(sockets, profile) if use_native else None)
        finally:
            last = qdisc()
            drops = dropped()
            print(f"source_udp sockets={len(sockets)} rcvbuf_total={budget} drops={drops}", flush=True)
            delta = [n-m for m, n in zip(first, last)]
            keys = ("drops", "requeues", "packets", "rx_packets", "tx_packets", "rx_bytes", "tx_bytes")
            print("source_qdisc", *(f"{k}={v}" for k, v in zip(keys, delta)), flush=True)
        require(drops == 0, "source_udp_drops")
        require(delta[0] == 0 and min(delta) == 0, "source_qdisc_loss_or_reset")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (GuardError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        print("guard=stop", str(exc) if isinstance(exc, GuardError) else type(exc).__name__, file=sys.stderr)
        sys.exit(1)
