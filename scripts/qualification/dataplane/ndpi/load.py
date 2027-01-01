"""Passive one-second samples for the isolated vpp-memif shadow lab.

CPU is percent of a single logical CPU. RSS is Linux /proc/stat RSS, excluding
HugeTLB. Worker wait_ms is runnable time waiting for a CPU, not time sleeping
or waiting for I/O. IPS sides are destinations. These independent snapshots
are not the end-of-run reconciliation. Only complete direct rows/drained lines
are used.
"""
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import time


class Process:
    def __init__(self, path):
        self.path = path
        self.start = self.last = None
        self.ticks = os.sysconf("SC_CLK_TCK")
        self.page_kib = os.sysconf("SC_PAGE_SIZE") // 1024

    def sample(self, now):
        try:
            # comm can contain whitespace and closing parentheses.
            f = self.path.read_bytes().rpartition(b") ")[2].split()
            ticks, started, rss = int(f[11]) + int(f[12]), int(f[19]), int(f[21])
        except (OSError, IndexError, ValueError):
            return None
        if self.start is None:
            self.start = started
        if started != self.start or f[0] in (b"X", b"Z"):
            return None
        cpu = None
        if self.last:
            t, previous = self.last
            if now > t and ticks >= previous:
                cpu = round(100 * (ticks - previous) / (self.ticks * (now - t)), 2)
        self.last = now, ticks
        return {"cpu_pct": cpu, "rss_kib": rss * self.page_kib}


class VPPWorkers:
    """Optional Linux per-thread schedstat deltas; missing data is not zero."""
    names = ("vpp_wk_0", "vpp_wk_1")

    def __init__(self, process, native=False, paired=False):
        self.process = process
        if native:
            self.names += ("gfw-wal", "gfw-insert-0", "gfw-insert-1")
            if paired:
                self.names += ("gfw-wal-pair",)
        self.last = {}

    @staticmethod
    def identity(task):
        # /proc/PID/task/TID/stat fields 1, 2, 3 and 22. Start ticks
        # distinguish a reused TID even if the worker has the same name.
        header, _, tail = (task / "stat").read_bytes().rpartition(b") ")
        tid, _, name = header.partition(b" (")
        f = tail.split()
        if (tid != task.name.encode() or f[0] in (b"X", b"Z", b"x")
                or not f[19].isdigit() or int(f[19]) >= 1 << 64):
            return None
        return name.decode("ascii"), int(tid), int(f[19])

    def counters(self, task):
        try:
            identity = self.identity(task)
            if not identity or identity[0] not in self.names:
                return None
            values = (task / "schedstat").read_bytes().split()
            if len(values) != 3 or not all(v.isdigit() and len(v) <= 20 for v in values):
                return None
            counts = tuple(map(int, values))  # run ns, runqueue wait ns, slices
            # Kernels with scheduler statistics disabled can emit three zeros.
            if not any(counts) or max(counts) >= 1 << 64 or identity != self.identity(task):
                return None
            return identity, counts
        except (OSError, ValueError, IndexError):
            return None

    def sample(self, now, alive=True):
        result = dict.fromkeys(self.names)
        previous, self.last = self.last, {}
        if not alive:
            return result
        try:
            tasks = list((self.process / "task").iterdir())
        except OSError:
            return result
        seen = set()
        for task in tasks:
            if not task.name.isdecimal() or task.name == self.process.name:
                continue
            data = self.counters(task)
            if not data:
                continue
            identity, counts = data
            name, tid, _ = identity
            if name in seen:  # ambiguous during a worker replacement
                result[name] = None
                self.last.pop(name, None)
                continue
            seen.add(name)
            self.last[name] = now, identity, counts
            if name not in previous:
                continue
            then, old_identity, old_counts = previous[name]
            elapsed = now - then
            if identity != old_identity or not 0 < elapsed <= 3:
                continue
            cpu, wait, slices = (n - old for n, old in zip(counts, old_counts))
            # Reject counter resets and implausible jumps near unsigned wrap.
            if min(cpu, wait, slices) < 0 or max(cpu, wait, slices) >= 1 << 63:
                continue
            result[name] = dict(tid=tid, interval_ms=round(elapsed * 1000, 3),
                                cpu_ms=round(cpu / 1e6, 3), cpu_pct=round(cpu / (elapsed * 1e7), 2),
                                wait_ms=round(wait / 1e6, 3))
        return result


def credits(path):
    try:
        with path.open("rb", buffering=0) as f:
            page = f.read(4096)
    except OSError:
        return None
    if len(page) != 4096:
        return None
    words = struct.unpack("=512Q", page)
    if words[224] != 2:
        return None
    return {side: {"rx": sum(words[i:i+16]), "blocked": sum(words[i+192:i+208])}
            for side, i in (("wan", 0), ("lan", 16))}


class Audit:
    # Never reread the entire audit file. Skip old output on first attach or
    # after a large burst, dropping the partial record at the cut.
    limit = 64 * 1024
    fields = re.compile(rb"\b(rows|ram|ram_bytes|wal|elapsed_ms|saved_vpp|lost|failures|"
                        rb"vpp_errors|confirmed|flight|peak_ram_rows)=([0-9]{1,20})(?=\s|$)")

    def __init__(self, path):
        self.path = path
        self.identity = self.last = self.updated = None
        self.offset = 0
        self.partial = b""
        self.skip = self.drained = False

    def lines(self):
        fd = os.open(self.path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            s = os.fstat(fd)
            if not stat.S_ISREG(s.st_mode):
                return []
            identity = (s.st_dev, s.st_ino)
            if identity != self.identity or s.st_size < self.offset:
                self.__init__(self.path)
                self.identity = identity
            if s.st_size == self.offset:
                return []
            if s.st_size - self.offset > self.limit:
                self.offset = s.st_size - self.limit
                self.partial, self.skip = b"", True
            data = os.pread(fd, s.st_size - self.offset, self.offset)
            self.offset += len(data)
        finally:
            os.close(fd)
        if self.skip:
            _, sep, data = data.partition(b"\n")
            self.skip = not sep
        lines = (self.partial + data).split(b"\n")
        self.partial = lines.pop()
        if len(self.partial) > self.limit:
            self.partial, self.skip = b"", True
        return lines

    def sample(self, now):
        try:
            lines = self.lines()
        except OSError:
            lines = []
        previous = self.last
        for line in lines:
            body = line.partition(b"direct ")[2]
            if not body.startswith((b"rows=", b"drained ")):
                continue
            values = {k.decode(): int(v) for k, v in self.fields.findall(body.partition(b" workers=")[0])}
            if not {"elapsed_ms", "confirmed"} <= values.keys():
                continue
            if body.startswith(b"drained "):
                # DirectAudit emits this after all three queues reach zero.
                values.update(ram=0, ram_bytes=0, wal=0, flight=0)
                self.drained = True
            elif not {"rows", "ram", "wal", "flight"} <= values.keys():
                continue
            self.last, self.updated = values, now
            if self.drained:
                break
        if self.last is None:
            return None
        # A long pause or repeat of the last row is not a throughput sample.
        rate = None
        if previous and previous is not self.last:
            ms = self.last["elapsed_ms"] - previous["elapsed_ms"]
            count = self.last["confirmed"] - previous["confirmed"]
            if 0 < ms <= 3000 and count >= 0:
                rate = round(1000 * count / ms, 2)
        age = now - self.updated
        return dict(self.last, audit_age_s=round(age, 3), stale=age > 3,
                    confirmed_s=rate, drained=self.drained)


def wal_device(path, sysfs=Path("/sys/dev/block")):
    dev = path.stat().st_dev
    return sysfs / f"{os.major(dev)}:{os.minor(dev)}" / "stat"


def device_sample(path):
    # Linux block stat fields 5,7,8,9,10,11. Includes all writers to the
    # filesystem's block device, not just the temporary WAL directory.
    try:
        fields = [int(x) for x in path.read_text().split()]
        if len(fields) < 11 or min(fields) < 0:
            return None
        return dict(writes=fields[4], sectors=fields[6], write_ms=fields[7],
                    inflight=fields[8], busy_ms=fields[9], weighted_ms=fields[10])
    except (OSError, ValueError):
        return None


def cgroup_write(path):
    """Keep devices separate. A missing io.stat or a reset is not a zero."""
    data = {}
    try:
        for line in path.read_text().splitlines():
            dev, *parts = line.split()
            if not re.fullmatch(r"[0-9]+:[0-9]+", dev) or dev in data:
                return None
            pairs = dict(item.split("=", 1) for item in parts)
            value = pairs["wbytes"]
            if len(pairs) != len(parts) or not re.fullmatch(r"[0-9]{1,20}", value) or int(value) >= 1 << 64:
                return None
            data[dev] = int(value)
    except (OSError, KeyError, ValueError):
        return None
    return data or None


def main(pids):
    native = os.getenv("GFW_LAB_NATIVE") == "1"
    names = ("vpp", "collector") if native else ("vpp", "ips", "collector")
    if (len(pids) != len(names) or not all(p.isdecimal() for p in pids)
            or os.getenv("GFW_AUDIT_LAB") != "isolated"
            or os.getenv("GFW_DIRECT_LAB") != "1" or not (native or os.getenv("GFW_LAB_SHADOW") == "1")):
        raise SystemExit("use vpp-memif.sh in the isolated lab")
    procs = {k: Process(Path("/proc") / pid / "stat")
             for k, pid in zip(names, pids)}
    workers = VPPWorkers(procs["vpp"].path.parent, native, os.getenv("GFW_LAB_WAL_PAIR") == "1")
    audit = Audit(Path("/tmp/audit"))
    page = Path("/run/gfw-fast/ips.credits")
    stop = Path("/tmp/gfw-load.stop")
    disk = wal_device(Path("/var/lib/gfw-vpp-wal")) if os.getenv("GFW_LAB_WAL_DISK") == "1" else None
    parent = os.getenv("GFW_LAB_WAL_BACKING")
    if parent and not re.fullmatch(r"[0-9]+:[0-9]+", parent):
        raise SystemExit("invalid WAL backing device")
    db_io = os.getenv("GFW_LAB_DB_IO") == "1"
    start = deadline = time.monotonic()
    while True:
        now = time.monotonic()
        row = dict(monotonic_s=round(now, 6), elapsed_s=round(now - start, 3))
        if disk is not None:
            row["wal_device"] = device_sample(disk)
            if parent:
                row["backing_device"] = device_sample(Path("/sys/dev/block") / parent / "stat")
            if db_io:
                row["wall_us"] = time.time_ns() // 1000
                row["db_wbytes"] = cgroup_write(Path("/run/gfw-db-stat"))
                row["engine_wbytes"] = cgroup_write(Path("/sys/fs/cgroup/io.stat"))
        row.update({name: proc.sample(now) for name, proc in procs.items()})
        row["vpp_workers"] = workers.sample(now, row["vpp"] is not None)
        row.update(credits=None if native else credits(page), audit=audit.sample(now))
        print(json.dumps(row, separators=(",", ":")), flush=True)
        if audit.drained or stop.exists() or row["collector"] is None:
            return
        deadline += 1
        current = time.monotonic()
        if current > deadline:
            deadline += int(current - deadline) + 1
        time.sleep(deadline - current)


if __name__ == "__main__":
    main(sys.argv[1:])
