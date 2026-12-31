"""Passive one-second samples for the isolated vpp-memif shadow lab.

CPU is percent of a single logical CPU. RSS is Linux /proc/stat RSS, excluding
HugeTLB. IPS sides are destinations. These independent snapshots are not the
end-of-run reconciliation. Only complete direct rows/drained lines are used.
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


def main(pids):
    if (len(pids) != 3 or not all(p.isdecimal() for p in pids)
            or os.getenv("GFW_AUDIT_LAB") != "isolated"
            or os.getenv("GFW_DIRECT_LAB") != "1" or os.getenv("GFW_LAB_SHADOW") != "1"):
        raise SystemExit("use vpp-memif.sh in the isolated shadow lab")
    procs = {k: Process(Path("/proc") / pid / "stat")
             for k, pid in zip(("vpp", "ips", "collector"), pids)}
    audit = Audit(Path("/tmp/audit"))
    page = Path("/run/gfw-fast/ips.credits")
    stop = Path("/tmp/gfw-load.stop")
    start = deadline = time.monotonic()
    while True:
        now = time.monotonic()
        row = dict(monotonic_s=round(now, 6), elapsed_s=round(now - start, 3))
        row.update({name: proc.sample(now) for name, proc in procs.items()})
        row.update(credits=credits(page), audit=audit.sample(now))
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
