"""Verify the isolated HTTP/WAL replay. Export numeric evidence, never packet contents."""
import argparse
import json
from pathlib import Path
import re
import runpy

rate = runpy.run_path(str(Path(__file__).with_name("rate-report.py")))


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def occupancy(stats):
    """Mean time per event, including drain, without summing concurrent workers' wall times."""
    blocks = stats["residence"]
    areas = stats["ram_ns"]
    require(len(areas) == len(blocks) == stats["blocks"] > 0, "need all segment timings")
    samples = sum(b[0] for b in blocks)
    times = dict(ram=sum(areas))
    for phase, key in (("ожидание выгрузки", "waiting"), ("распаковка и проверка", "unpack"),
                       ("INSERT", "insert"), ("сверка", "readback"), ("удаление", "unlink")):
        durations = stats["phases"][phase]
        require(len(durations) == len(blocks), "incomplete phase timing")
        times[key] = sum(b[0] * round(ms * 1e6) for b, ms in zip(blocks, durations))
    require(sum(times.values()) - times["ram"] == sum(b[0]*(b[4]-b[3]) for b in blocks),
            "missing time between publish and acknowledgement")
    times["total"] = sum(times.values())
    return {name: ns/(samples*1e6) for name, ns in times.items()}


def publication_path(stats):
    """Attribute wall time before the last input to the next ordered WAL publication.

    Two encoders can share a start time. Clip the second interval at the
    first receipt so overlapping work never inflates wall time. Time before
    dispatch includes batch formation and any wait for a reusable slot.
    """
    blocks = stats["residence"]
    begin, stop = blocks[0][1], blocks[-1][2]
    stages = {"setup": "подготовка", "encode": "кодирование", "sync": "синхронизация", "publish": "публикация"}
    totals = dict(dispatch=0, **dict.fromkeys(stages, 0))
    previous, gaps = begin, []
    for i, (_, _, newest, durable, _) in enumerate(blocks):
        if previous >= stop:
            break
        durations = {key: round(stats["phases"][name][i]*1e6) for key, name in stages.items()}
        start = durable-sum(durations.values())
        require(newest <= start and previous <= durable and min(durations.values()) >= 0, "bad WAL dispatch time")
        span = min(stop, durable)-previous
        gaps.append(span)
        totals["dispatch"] += max(0, min(stop, start)-previous)
        for key, ns in durations.items():
            totals[key] += max(0, min(stop, start+ns)-max(previous, start))
            start += ns
        previous = durable
    require(0 < stop-begin == sum(totals.values()) == sum(gaps), "missing WAL publication time")
    return dict(duration_ns=stop-begin, stages_ns=totals, longest_gap_ns=max(gaps))


def sender_state(stats, window):
    """Count rows by stage at the stamp of the last admitted event, before drain."""
    blocks = stats["residence"]
    last = blocks[-1][2]
    stages = {"unpack": "распаковка и проверка", "insert": "INSERT", "readback": "сверка", "unlink": "удаление"}
    rows = dict.fromkeys(stages, 0)
    for i, (n, _, _, durable, ack) in enumerate(blocks):
        start = stats["taken"][i]
        if not durable <= start <= last < ack:
            continue
        # Both members of a joint request are in flight. Unlike elapsed
        # time, the row count includes each member's own contribution.
        for key, name in stages.items():
            end = start + round(stats["phases"][name][i]*1e6)
            if start <= last < end:
                rows[key] += n
            start = end
        require(start == ack, "bad in-flight phase timing")
    require(sum(rows.values()) == window["inflight_end"] and
            window["waiting_end"] + sum(rows.values()) == window["disk_end"],
            "bad in-flight row balance")
    return rows


def drain_breakdown(stats):
    """Wall time on the last sender after the final input. Count a joint request only once."""
    blocks = stats["residence"]
    last = blocks[-1][2]
    stride = 2 if stats["adjacent"] else 1
    final = max(range(len(blocks)), key=lambda i: blocks[i][4])
    senders = stats.get("senders", 2)
    lane = final // stride % senders
    phases = ("распаковка и проверка", "INSERT", "сверка", "удаление")
    spent = dict(wait_ns=0, unpack_ns=0, insert_ns=0, readback_ns=0, unlink_ns=0)
    cursor, previous, requests = last, None, 0
    for i, (_, _, _, durable, ack) in enumerate(blocks):
        if i // stride % senders != lane or ack <= last:
            continue
        durations = [round(stats["phases"][name][i]*1e6) for name in phases]
        start = ack-sum(durations)
        if previous == (start, ack, durations):
            continue  # wal_timeline has already validated joint membership
        require(start >= durable and (previous is None or start >= cursor), "invalid sender interval")
        previous = start, ack, durations
        requests += 1
        spent["wait_ns"] += max(0, start-cursor)
        for key, ns in zip(("unpack_ns", "insert_ns", "readback_ns", "unlink_ns"), durations):
            spent[key] += max(0, start+ns-max(start, last))
            start += ns
        cursor = ack
    require(last+sum(spent.values()) == blocks[final][4], "incomplete drain accounting")
    return dict(lane=lane, requests=requests, **spent)


def merge_history(lines, stats, parts):
    """Align the isolated DB's realtime part_log with VPP monotonic samples."""
    clocks = [s for s in lines if s.startswith("GFW file db_clock")]
    records = [s for s in lines if s.startswith("GFW file db_merge")]
    if not clocks and not records:
        return None
    require(parts and len(clocks) == 2 and len(records) == parts["finished"],
            "incomplete clock or merge history")
    offsets = []
    for line in clocks:
        require(re.fullmatch(r"GFW file db_clock(?: [0-9]{1,20}){3}", line), "invalid clock sample")
        start, wall, end = map(int, line.split()[3:])
        require(0 < start <= end <= start+1000000 and end < wall, "uncertain clock sample")
        offsets.extend((wall-start, wall-end))
    blocks = stats["residence"]
    begin, end = blocks[0][1], max(b[4] for b in blocks)
    drift = max(offsets)-min(offsets)
    require(int(clocks[0].split()[-1]) <= begin < end <= int(clocks[1].split()[3])
            and drift <= 1000000, "clock step or unbracketed timeline")
    offset = (max(offsets)+min(offsets))//2
    merged, elapsed = [], 0
    for line in records:
        require(re.fullmatch(r"GFW file db_merge\t1\t1(?:\t[0-9]{1,20}){3}", line), "unpaired merge")
        first, final, ms = map(int, line.split("\t")[3:])
        a, b = first*1000-offset, final*1000-offset
        require(0 < a <= b and (not merged or a >= merged[-1][0]), "invalid merge interval")
        elapsed += ms
        # Intersect against a union: two simultaneous merges must never
        # charge a sender twice. Clip post-ACK time only when querying.
        if merged and a <= merged[-1][1]:
            merged[-1] = merged[-1][0], max(merged[-1][1], b)
        else:
            merged.append((a, b))
    require(elapsed == parts["elapsed_ms"], "merge duration mismatch")
    return dict(offset_ns=offset, clock_spread_ns=drift, window_ns=end-begin, intervals=merged,
                active_ns=sum(max(0, min(b, end)-max(a, begin)) for a, b in merged))


IO_MODES = {
    # Min bytes to use direct I/O, merge read limit, min bytes for Wide.
    "buffered": (0, 0, 64 << 20),
    "limited": (0, 24 << 20, 64 << 20),
    "paced": (0, 96 << 20, 64 << 20),
    "paced192": (0, 192 << 20, 64 << 20),
    "direct": (1, 0, 64 << 20),
    "horizontal": (0, 0, 64 << 20),
    "horizontal-limited": (0, 24 << 20, 64 << 20),
    "compact": (0, 0, 1024 << 20),
    "compact-limited": (0, 24 << 20, 1024 << 20),
}


CODECS = {"stock": (28, 0, 0, 0), "event": (28, 1, 1, 0), "flow": (28, 1, 0, 1),
          "ids": (28, 2, 1, 1), "packets": (15, 1, 1, 1), "packets-delta": (15, 2, 1, 1)}


def wal_compression(lines, blocks, raw):
    markers = [s for s in lines if s.startswith(("GFW WAL LZ4", "GFW WAL ZSTD"))]
    require(len(markers) == 1, "missing or ambiguous WAL codec")
    match = re.fullmatch(r"GFW WAL (LZ4|ZSTD) blocks=(\d+) stored_bytes=(\d+)", markers[0])
    require(match and 0 < int(match[2]) <= blocks and 0 < int(match[3]) < raw, "invalid WAL compression")
    return dict(codec=match[1], compressed=int(match[2]), stored_bytes=int(match[3]))


def storage_evidence(lines, parts, io):
    """Keep actual disk activity separate from compressed column sizes."""
    codec = [s for s in lines if s.startswith("GFW file db_codec")]
    sizes = [s for s in lines if s.startswith("GFW file db_volume")]
    samples = [s for s in lines if s.startswith("GFW file storage")]
    if not (codec or sizes or samples):
        return None
    require(parts and io and len(codec) == len(sizes) == 1 and len(samples) == 6,
            "incomplete storage evidence")
    fields = codec[0].split("\t")
    require(len(fields) == 6 and fields[0] == "GFW file db_codec" and fields[1] in CODECS,
            "unexpected column profile")
    name = fields[1]
    shape = CODECS[name]
    require(fields[2:] == list(map(str, shape)), "column codec mismatch")
    require(re.fullmatch(r"GFW file db_volume(?:\t[0-9]{1,20}){5}", sizes[0]), "invalid storage metrics")
    active, rows, total, packed, raw = map(int, sizes[0].split("\t")[1:])
    require((active, rows) == (parts["active"], parts["active_rows"]) and
            0 < packed <= total and raw > 0, "storage totals mismatch")
    keys = ("read_sectors", "writes", "write_sectors", "write_ms", "busy_ms", "weighted_ms")
    result = dict(codec=name, total_bytes=total, packed_bytes=packed, raw_bytes=raw)
    previous = {}
    for i, line in enumerate(samples):
        point = ("begin", "drain", "frozen")[i//2]
        layer = ("disk", "wal")[i%2]
        require(re.fullmatch(f"GFW file storage {layer} {point}"+r"(?: [0-9]{1,20}){6}", line),
                "invalid disk sample")
        current = list(map(int, line.split()[5:]))
        if point == "begin":
            result[layer] = {}
        else:
            change = dict(zip(keys, (v-u for u, v in zip(previous[layer], current))))
            require(min(change.values()) >= 0 and
                    (point != "drain" or (change["writes"] and change["write_sectors"])),
                    "reversed or missing disk writes")
            result[layer][point] = change
        previous[layer] = current
    return result


def merge_progress(history, blocks, windows):
    """Count block completions during input only. These are rates, not service times."""
    from bisect import bisect_right
    start, stop = blocks[0][1], blocks[-1][2]
    spans = [(max(a, start), min(b, stop)) for a, b in history["intervals"]
             if a < stop and b > start]
    starts = [a for a, b in spans]
    active = sum(b-a for a, b in spans)
    require(stop-start == windows[-1]["end_ns"] and 0 <= active <= stop-start,
            "inconsistent input clock")
    out = {"idle": dict(ns=stop-start-active), "busy": dict(ns=active)}
    for index, field in ((3, "wal_rows"), (4, "ack_rows")):
        totals = [0, 0]
        for block in blocks:
            t = block[index]
            if t > stop:
                continue
            # Treat intervals as (start, end] to match queue_history's cuts.
            pos = bisect_right(starts, t-1)-1
            totals[pos >= 0 and t <= spans[pos][1]] += block[0]
        require(sum(totals) == sum(w[field] for w in windows), "incomplete merge receipts")
        out["idle"][field], out["busy"][field] = totals
    return out


def part_io(lines, parts, history, stats, windows, costs):
    """Check all part events against totals and only then attribute merge I/O."""
    profile = [s for s in lines if s.startswith("GFW file merge_io")]
    layout = [s for s in lines if s.startswith("GFW file db_layout")]
    data = [s for s in lines if s.startswith("GFW file db_io")]
    algorithm = [s for s in lines if s.startswith("GFW file db_algorithm")]
    if not (profile or data or layout or algorithm):
        return None  # dev.245 and non-profiled replays
    require(history and parts and parts["enabled"] and len(profile) == 1 and
            len(data) == parts["created"] + parts["finished"], "incomplete part I/O profile")
    name = profile[0].split("=", 1)[-1].split(" ")[0]
    require(name in IO_MODES, "unexpected merge I/O mode")
    direct, limit, wide = IO_MODES[name]
    require(profile[0] == f"GFW file merge_io={name} direct={direct} bandwidth={limit}",
            "inconsistent merge settings")
    require(len(algorithm) == 1 and re.fullmatch(r"GFW file db_algorithm\t[01](?:\t[0-9]{1,20}){2}", algorithm[0]),
            "missing merge algorithm")
    allowed, horizontal, vertical = map(int, algorithm[0].split("\t")[1:])
    require(allowed == int(not name.startswith("horizontal")) and
            horizontal+vertical == parts["finished"] and (allowed or vertical == 0),
            "merge algorithm mismatch")
    require(len(layout) == 1 and re.fullmatch(r"GFW file db_layout(?:\t[0-9]{1,20}){7}", layout[0]),
            "invalid part layout")
    threshold, fresh, compact, columnar, raw_rows, packed_rows, wide_rows = map(int, layout[0].split("\t")[1:])
    require(threshold == wide and fresh+compact+columnar == parts["active"]
            and raw_rows+packed_rows+wide_rows == parts["active_rows"]
            and all((n == r == 0) or (0 < n <= r) for n, r in
                    ((fresh, raw_rows), (compact, packed_rows), (columnar, wide_rows))),
            "part layout mismatch")
    shape = dict(horizontal_merges=horizontal, vertical_merges=vertical, fresh=fresh, compact=compact, wide=columnar,
                 fresh_rows=raw_rows, compact_rows=packed_rows, wide_rows=wide_rows)
    keys = ("sources", "rows", "bytes", "direct_buffers", "direct_failed", "limited_bytes",
            "sleep_us", "file_syncs", "dir_syncs", "file_sync_us", "dir_sync_us",
            "read_bytes", "write_bytes", "io_wait_us", "user_us", "system_us")
    sums = {k: dict.fromkeys(keys, 0) for k in ("new", "merge")}
    first = stats["residence"][0][1]
    ack = max(b[4] for b in stats["residence"])
    cuts = [first+w["end_ns"] for w in windows]+[ack]
    levels = []
    peak = live = created = finished = last = max_sync = 0
    merge_ends = sorted(int(s.split("\t")[4]) for s in lines if s.startswith("GFW file db_merge\t"))
    for line in data:
        fields = line.split("\t")
        require(len(fields) == len(keys)+3 and fields[0] == "GFW file db_io" and fields[2] in sums and
                all(re.fullmatch(r"[0-9]{1,20}", x) for x in fields[1:2]+fields[3:]), "invalid part I/O record")
        when, kind = int(fields[1]), fields[2]
        stamp = when*1000-history["offset_ns"]
        require(stamp >= first and stamp >= last, "part time out of order")
        last = stamp
        while len(levels) < len(cuts) and stamp > cuts[len(levels)]:
            levels.append(live)
        item = dict(zip(keys, map(int, fields[3:])))
        require(item["rows"] and item["bytes"] and item["file_syncs"] and item["dir_syncs"],
                "missing durable part I/O")
        if kind == "merge":
            require(finished < len(merge_ends) and when == merge_ends[finished]
                    and 2 <= item["sources"] <= live, "inconsistent merge inputs")
            require(not item["direct_failed"] and bool(item["direct_buffers"]) == bool(direct)
                    and bool(item["limited_bytes"]) == bool(limit) and (limit or not item["sleep_us"]),
                    "unverified merge I/O path")
            max_sync = max(max_sync, item["file_sync_us"])
            live -= item["sources"]
            finished += 1
        else:
            require(not item["sources"] and stamp <= ack, "unexpected part creation")
            created += 1
        live += 1
        peak = max(peak, live)
        for key in keys:
            sums[kind][key] += item[key]
    levels += [live]*(len(cuts)-len(levels))
    require((created, finished, live) == (parts["created"], parts["finished"], parts["active"])
            and sums["new"]["rows"] == parts["input_rows"] and sums["new"]["bytes"] == parts["input_bytes"]
            and sums["merge"]["rows"] == parts["output_rows"] and sums["merge"]["bytes"] == parts["merged_bytes"]
            and sums["merge"]["sources"] == parts["sources"], "part I/O totals mismatch")
    # Query-level and part-level records must agree for inserts even if
    # a request created several parts. Background merges are separate.
    syncs = ("file_syncs", "dir_syncs", "file_sync_us", "dir_sync_us")
    require(costs and all(sums["new"][k] == costs["insert"].get(k) for k in syncs),
            "insert sync counters mismatch")
    return dict(mode=name, layout=shape, bandwidth=limit, threshold=wide, peak=peak, windows=levels[:-1],
                input=merge_progress(history, stats["residence"], windows),
                at_ack=levels[-1], post_ack_ns=max(0, last-ack), max_file_sync_us=max_sync, **sums)


def merge_cost(history, intervals):
    """Sum wall times on all senders, attributing only the intersection."""
    from bisect import bisect_right
    starts, totals = [], [0]
    for a, b in history["intervals"]:
        starts.append(a)
        totals.append(totals[-1]+b-a)

    def integral(t):
        k = bisect_right(starts, t)
        return 0 if not k else totals[k]-max(0, history["intervals"][k-1][1]-t)

    total = busy = slow = slow_busy = peak = peak_busy = 0
    for a, b in intervals:
        duration = b-a
        overlap = integral(b)-integral(a)
        require(0 <= overlap <= duration, "invalid overlap")
        total += duration
        busy += overlap
        if duration > peak:
            peak, peak_busy = duration, overlap
        if duration >= 100000000:
            slow += 1
            slow_busy += int(overlap*2 >= duration)
    return dict(total_ns=total, busy_ns=busy, max_ns=peak, max_busy_ns=peak_busy,
                slow=slow, slow_majority=slow_busy)


def release_breakdown(lines, stats, drain, history=None):
    """Account for each request once. Wall time includes waits and descheduling."""
    flags = [s for s in lines if s.startswith("GFW WAL release")]
    records = [s for s in lines if s.startswith("GFW release")]
    if not flags and not records:
        return None  # pre-dev.245 timeline
    require(flags in (["GFW WAL release_v1 reuse=0"], ["GFW WAL release_v1 reuse=1"]),
            "missing or invalid release profile")
    reuse = flags[0].endswith("=1")
    blocks = stats["residence"]
    require(len(records) == len(blocks) == stats["blocks"], "incomplete release timeline")
    names = ("unlink", "fence", "unmap_wire", "close_wire", "unmap_wal", "close_wal", "publish")
    stages = {name: [] for name in names}
    intervals = {name: [] for name in ("insert", "readback", "fence")}
    tail = dict.fromkeys(names, 0)
    senders = stats.get("senders", 2)
    prior = [None] * senders
    # At most two memfds per uploader, never shared across threads.
    capacities = [[0, 0] for _ in range(senders)]
    hits = allocated = requests = 0
    last = blocks[-1][2]
    for i, line in enumerate(records):
        require(re.fullmatch(r"GFW release(?: [0-9]{1,20}){8} [01]", line), "invalid release record")
        idx, *times, cap, hit = map(int, line.split()[2:])
        ack = blocks[i][4]
        begin = ack-round(stats["phases"]["удаление"][i]*1e6)
        bounds = [begin, *times, ack]
        require(idx == i and bounds == sorted(bounds) and 0 <= cap <= 65536*768+1024,
                "invalid release sequence")
        lane = (i // 2 if stats["adjacent"] else i) % senders
        second = prior[lane] and prior[lane][-1] == ack
        if second:
            require(bounds == prior[lane], "release times disagree within pair")
            prior[lane] = None
        else:
            prior[lane] = bounds
            requests += 1
            if history is not None:
                read = begin-round(stats["phases"]["сверка"][i]*1e6)
                insert = read-round(stats["phases"]["INSERT"][i]*1e6)
                intervals["insert"].append((insert, read))
                intervals["readback"].append((read, begin))
                intervals["fence"].append((times[0], times[1]))
            for key, start, end in zip(names, bounds, bounds[1:]):
                stages[key].append(end-start)
                if lane == drain["lane"]:
                    tail[key] += max(0, end-max(start, last))
        slot = 1 if second else 0
        previous = capacities[lane][slot]
        if hit:
            require(reuse and cap and cap == previous, "invalid wire reuse")
            hits += 1
        elif cap:
            require(not reuse or cap > previous, "wire buffer did not grow")
            allocated += 1
            if reuse:
                capacities[lane][slot] = cap
    require(requests == len(records)-stats["joined"] and sum(tail.values()) == drain["unlink_ns"],
            "release accounting mismatch")
    costs = {key: dict(total_ns=sum(vals), max_ns=max(vals),
                       p95_ns=sorted(vals)[(95*requests-1)//100], tail_ns=tail[key])
             for key, vals in stages.items()}
    merges = None
    if history is not None:
        merges = {k: v for k, v in history.items() if k not in ("intervals", "offset_ns")}
        merges.update({k: merge_cost(history, v) for k, v in intervals.items()})
    return dict(reuse=reuse, requests=requests, hits=hits, allocated=allocated, merges=merges,
                retained_bytes=sum(map(sum, capacities)), stages=costs)


def database_costs(lines, blocks, rows, joined=0, read_pair=False):
    """Only synchronous inserts and their byte-for-byte readbacks from a private DB."""
    keys = ("requests", "rows", "elapsed_ms", "user_us", "system_us", "cpu_wait_us", "io_wait_us",
            "delayed_ms", "file_syncs", "file_sync_us", "dir_syncs", "dir_sync_us", "parts")
    out = {}
    for line in lines:
        if not line.startswith("GFW file db_cost"):
            continue
        row = line.split("\t")
        fields = keys + (("marks", "read_rows", "read_bytes") if len(row) == len(keys)+5 else ())
        require(len(row) == len(fields)+2 and row[0] == "GFW file db_cost" and
                row[1] in ("insert", "verify") and row[1] not in out and
                all(re.fullmatch(r"[0-9]+", v) for v in row[2:]), "invalid database counters")
        item = dict(zip(fields, map(int, row[2:])))
        expected = blocks-joined if row[1] == "insert" or read_pair else blocks
        require(item["requests"] == expected and item["rows"] == rows, "database query count mismatch")
        out[row[1]] = item
    require(not out or set(out) == {"insert", "verify"}, "missing database stage")
    if out:
        verify = out["verify"]
        require(out["insert"].keys() == verify.keys(), "partial database counters")
        if "marks" in verify:
            require(verify["marks"] and verify["read_rows"] >= rows and verify["read_bytes"],
                    "invalid readback counters")
    return out


def part_counts(lines, rows, requests):
    """Check physical rows independently of the visible ReplacingMergeTree result."""
    records = [line for line in lines if line.startswith("GFW file db_parts")]
    if not records:
        return None  # Older runs without physical counters cannot attest merges.
    keys = ("enabled", "created", "input_rows", "started", "finished", "concurrent",
            "sources", "read_rows", "output_rows", "elapsed_ms", "input_bytes",
            "merged_bytes", "errors", "active", "active_rows")
    fields = records[0].split("\t")
    require(len(records) == 1 and fields[0] == "GFW file db_parts" and
            len(fields) == len(keys)+1 and all(re.fullmatch(r"[0-9]+", v) for v in fields[1:]),
            "malformed part history")
    p = dict(zip(keys, map(int, fields[1:])))
    require(not p["errors"], "failed or interrupted part operations: %d" % p["errors"])
    require(p["enabled"] in (0, 1) and p["input_bytes"] and
            0 < requests <= p["created"] <= rows and p["input_rows"] == rows == p["active_rows"],
            "physical insert count mismatch")
    done = p["finished"]
    require(p["started"] == done and p["concurrent"] <= done and
            p["read_rows"] == p["output_rows"] and p["active"] > 0 and
            p["active"] + p["sources"] == p["created"] + done, "incomplete or lossy merge")
    if done:
        require(p["enabled"] and p["sources"] >= done*2 and p["read_rows"] >= p["sources"]
                and p["merged_bytes"], "invalid merged parts")
    else:
        require(not any(p[k] for k in ("sources", "read_rows", "merged_bytes", "elapsed_ms")),
                "unexpected merge activity")
    return p


def native_checks(lines, blocks, rows):
    """Older builds did not report the SELECT layout."""
    matches = [line for line in lines if line.startswith("GFW WAL native")]
    if not matches:
        return None
    pattern = (r"GFW WAL native accelerated=([01]) exact_blocks=(\d+) exact_rows=(\d+)"
               r" split_blocks=(\d+) split_rows=(\d+)")
    m = re.fullmatch(pattern, matches[0])
    require(len(matches) == 1 and m, "ambiguous Native counters")
    accelerated, exact, single, split, fragmented = map(int, m.groups())
    require(exact+split == blocks and single+fragmented == rows and
            exact <= single <= 65536*exact and 2*split <= fragmented <= 65536*split,
            "incomplete Native verification")
    return dict(accelerated=accelerated, exact_blocks=exact, exact_rows=single,
                split_blocks=split, split_rows=fragmented)


def delay_bounds(blocks, data, column):
    """Bound each percentile using every segment, including the >=4096 ms bin."""
    total = sum(b[0] for b in blocks)
    require(total == data["rows"] > 0 and column in (3, 4), "incomplete delay measurements")
    def weighted(endpoint, pct):
        seen = 0
        for ns, count in sorted((b[column]-b[endpoint], b[0]) for b in blocks):
            seen += count
            if 100*seen >= pct*total:
                return ns//1000
    peak = max(b[column]-b[1] for b in blocks)//1000
    tail = data["ge4096"]
    require(data["max_us"] == peak and 0 <= tail <= total and bool(tail) == (peak >= 4096000),
            "peak or overflow count disagrees with timeline")
    for pct in (50, 95, 99):
        lo, hi = weighted(2, pct), weighted(1, pct)
        value = data[f"p{pct}_ms"]
        require((value == 4096) == (100*(total-tail) < pct*total) and
                min(lo//1000, 4096) <= value <= min(hi//1000, 4096), "percentile disagrees with timeline")
    # Intersect the interval supplied by the last bin with the exact
    # per-segment limits, rounding both to the same whole microseconds.
    return (max(lo, value*1000), hi if value == 4096 else min(hi, value*1000+999))


PLACEMENTS = {"shared": ("4,5,7", "4,5,7"), "helper": ("4,5,7", "3"),
              "elastic": ("3,4,5,7", "3,4,5,7"), "priority": ("3,4,5,7", "4,5,7")}


def ring_capacity(log):
    sizes = [s for s in log.splitlines() if s.startswith("GFW WAL HugeTLB=")]
    if not sizes:
        require(" capacity 4194304 high-water " not in log, "missing HugeTLB evidence")
        return 524288
    require(sizes == ["GFW WAL HugeTLB=1083392 KiB"] and
            " capacity 4194304 high-water " in log, "inconsistent HugeTLB ring")
    return 4194304


def sender_placement(lines, encoders, count):
    """Distinguish historical shared runs from measured CPU placement."""
    hosts = [s for s in lines if s.startswith("GFW file db_spread")]
    masks = [s for s in lines if s.startswith("GFW file senders=")]
    profiles = [s for s in lines if s.startswith("GFW file placement=")]
    samples = [s for s in lines if s.startswith("GFW file sender ")]
    weights = [s for s in lines if s.startswith(("GFW file db_weight", "GFW file vpp_weight"))]
    if not profiles:
        require(not weights, "missing weighted profile")
        require(count == 2 and not samples and (not hosts and not masks or
                hosts == ["GFW file db_spread=1"] and masks == ["GFW file senders=2 cpus=4,5,7"]),
                "incomplete CPU placement")
        return bool(hosts), None
    require(len(profiles) == 1 and not hosts and encoders in (2, 4), "wrong CPU profile")
    name = profiles[0].split("=")[1].split(" ")[0]
    require(name in PLACEMENTS, "unknown CPU placement")
    db, senders = PLACEMENTS[name]
    if name == "priority":
        require(len(weights) == 2 and weights[0] == "GFW file db_weight=100" and
                re.fullmatch(r"GFW file vpp_weight=[1-9][0-9]{2,4}", weights[1]) and
                100 < int(weights[1].split("=")[1]) <= 10000, "wrong CPU weights")
    else:
        require(not weights, "unexpected CPU weights")
    require(profiles == [f"GFW file placement={name} db={db}"] and
            masks == [f"GFW file senders={count} cpus={senders}"], "CPU masks disagree")
    require(len(samples) == 2*count, "missing sender scheduler counters")
    previous, deltas = {}, []
    for i, line in enumerate(samples):
        phase = "begin" if i < count else "drain"
        m = re.fullmatch(rf"GFW file sender {phase} ([1-9][0-9]*) (\d+) (\d+) (\d+)", line)
        require(m, "bad scheduler sample")
        tid, *values = map(int, m.groups())
        if i < count:
            require(tid not in previous, "duplicate sender")
            previous[tid] = values
        else:
            require(tid in previous, "sender replaced during replay")
            cpu, wait, slices = (v-p for v, p in zip(values, previous.pop(tid)))
            require(cpu >= 0 and wait >= 0 and slices >= 0, "scheduler counter decreased")
            deltas.append(dict(cpu_ns=cpu, wait_ns=wait, slices=slices))
    require(any(d["cpu_ns"] > 0 for d in deltas), "missing sender CPU time")
    placement = dict(mode=name, db=db, senders=senders, threads=deltas)
    if weights:
        placement.update(db_weight=100, vpp_weight=int(weights[1].split("=")[1]))
    return True, placement


def preparation(lines, replay, work, wal):
    """Charge work through completion of each block, including concurrent encoders."""
    samples = [line for line in lines if line.startswith("GFW replay prepare")]
    hashes = [line for line in lines if line.startswith("GFW replay overlap")]
    if not samples:
        require(not hashes, "digest without preparation counters")
        return None  # pre-dev.249
    require(len(samples) == 1, "duplicate preparation counters")
    keys = "layout rows blocks columns_ns codec_ns digest_ns encode_ns sync_ns helper_rows".split()
    match = re.fullmatch("GFW replay prepare"+"".join(rf" {key}=(\d+)" for key in keys), samples[0])
    require(match, "bad preparation counters")
    x = dict(zip(keys, map(int, match.groups())))
    require(x["layout"] in (1, 2, 3) and x["rows"] == replay["rows"] and x["blocks"] == replay["blocks"] and
            x["helper_rows"] == work["helper_rows"] <= x["rows"], "wrong encoder sample")
    require(x["columns_ns"] + x["codec_ns"] + x["digest_ns"] == x["encode_ns"] and
            min(x["columns_ns"], x["digest_ns"], x["sync_ns"]) > 0 and
            (not wal.get("compressed") or x["codec_ns"] > 0) and
            x["encode_ns"]//1000 == wal["encode_us"] and x["sync_ns"]//1000 == wal["sync_us"],
            "inconsistent encoder timing")
    if hashes:
        require(len(hashes) == 1 and work["encoders"] == 2, "wrong overlap configuration")
        hit = re.fullmatch(r"GFW replay overlap blocks=(\d+) rows=(\d+) cpu_ns=(\d+) wait_ns=(\d+)", hashes[0])
        require(hit, "bad overlap counters")
        h = dict(zip(("blocks", "rows", "cpu_ns", "wait_ns"), map(int, hit.groups())))
        # Small raw blocks (<128 rows) have no inner digest.
        require(0 < h["blocks"] <= x["blocks"]-2*work["pairs"] and
                128*h["blocks"] <= h["rows"] <= min(x["rows"]-work["helper_rows"], 65536*h["blocks"]) and
                h["cpu_ns"] > 0 and h["wait_ns"] <= x["digest_ns"], "inconsistent overlap counters")
        x["overlap"] = h
    return x


def companion_wait(lines, stats):
    samples = [s for s in lines if s.startswith("GFW replay coalesce")]
    if not samples:
        return None
    match = re.fullmatch(r"GFW replay coalesce budget_ms=120 tries=(\d+) hits=(\d+) wait_ns=(\d+)", samples[0])
    require(len(samples) == 1 and match and stats["adjacent"], "bad companion wait profile")
    tries, hits, wait = map(int, match.groups())
    require(hits <= stats["joined"] <= stats["blocks"]//2 and hits <= tries <= (stats["blocks"]+1)//2
            and tries-hits <= stats["blocks"]-2*stats["joined"] and bool(tries) == bool(wait),
            "companion wait mismatch")
    return dict(budget_ms=120, tries=tries, hits=hits, wait_ns=wait)


def packet_view(lines, prep, n):
    markers = [s for s in lines if s.startswith(("GFW file packet_", "GFW file db_codec\tpackets"))]
    if prep and prep["layout"] == 3:
        require(sum(s.startswith("GFW file db_codec") for s in lines) == 1, "ambiguous packet codec")
        require(len(markers) == 3 and markers[0] in ("GFW file db_codec\tpackets\t15\t1\t1\t1",
                                                    "GFW file db_codec\tpackets-delta\t15\t2\t1\t1") and
                markers[1:] == ["GFW file packet_schema=15 view=28", f"GFW file packet_view\t{n}\t0"],
                "incomplete packet view audit")
        return dict(columns=15, view_columns=28, rows=n, mismatches=0, codec=markers[0].split("\t")[1])
    require(not markers, "unexpected packet schema")
    return None


def release_gap(stats, pressure, windows):
    """Distinguish a synced WAL block from a slot the producer could reuse.

    The writer timestamps the publication, saves latency samples and only
    then advances tail. The next publication cannot precede this advance.
    The input timestamp precedes the failed admission, when tail was read.
    """
    frontier = pressure["durable"]
    synced = sum(w["wal_rows"] for w in windows)
    released = 0
    for count, _, _, durable, _ in stats["residence"]:
        if released == frontier:
            pending = synced - frontier
            require(pending in (0, count) and
                    (pending == count) == (durable <= stats["residence"][-1][2]),
                    "invalid ring release gap")
            return dict(released=frontier, synced=synced, pending=pending, next_block=count)
        released += count
    raise ValueError("tail is not an ordered WAL boundary")


def rejected_prefix(log, audit, reference, passes):
    """Diagnose saturation without ever turning the rejected rate into a pass."""
    lines = log.splitlines()

    def sample(prefix, keys):
        matches = [line for line in lines if line.startswith(prefix+" "+keys.split()[0]+"=")]
        require(len(matches) == 1, prefix)
        pattern = re.escape(prefix)+"".join(rf" {key}=(\d+)" for key in keys.split())
        match = re.fullmatch(pattern, matches[0])
        require(match, "bad rejection sample")
        return dict(zip(keys.split(), map(int, match.groups())))

    require("GFW VPP smoke verified" not in lines and "GFW replay rows=" not in log and
            "GFW WAL volume detached" in lines and "GFW file db_full=1" in lines and
            "GFW file pollers=2 cpu=2" in lines, "ambiguous prefix")
    flowbits = [s for s in lines if s.startswith("GFW Flowbits ")]
    require(flowbits and re.search(r" alerts=\d+ deferred=0 incomplete=0$", flowbits[-1]),
            "missing or incomplete response inspection")
    stop = sample("GFW replay saturated", "capacity accepted acked")
    pressure = sample("GFW replay pressure", "target_mbps wire_bits processing_us durable confirmed drain_us")
    prefix = sample("GFW rejected", "prefix lan drops bits passes")
    n = stop["accepted"]
    per = reference["packets"]+4096
    laps, last = divmod(n, per)
    partial_denies = max(0, last-reference["packets"])
    require(audit.get("status") == "rejected" and audit["pcap"] == reference["pcap"] and
            "GFW loaded image uri " + reference["index"] in lines and
            1 <= passes == prefix["passes"] == audit["passes"] <= 32 and
            0 < n < per*passes and n == stop["acked"] == prefix["prefix"] == audit["rows"] and
            n == audit["wan"]+audit["lan"] and audit["lan"] == prefix["lan"] and
            audit["wire_bits"] == pressure["wire_bits"] == prefix["bits"] and
            audit["drops"] == prefix["drops"] == 4096*laps+partial_denies and
            audit["deny_rules"] == min(audit["drops"], 4096) and
            laps*reference["alerts"] <= audit["alerts"] <= (laps+int(last > 0))*reference["alerts"],
            "rejected prefix disagrees with source")
    require(stop["capacity"] == n-pressure["durable"] == ring_capacity(log) and
            0 <= pressure["confirmed"] <= pressure["durable"] and
            min(pressure["processing_us"], pressure["drain_us"], pressure["wire_bits"]) > 0 and
            lines.count(f"{n}\t{n}\t{audit['drops']}") == 1 and
            f"GFW WAL async acked {n} pending 0 lost 0 uncertain 0 errors 0 " in log,
            "incomplete rejected WAL or duplicate")
    rate["volume_evidence"](log)
    stats = rate["wal_timeline"](log, n, expected_slots=128)
    work = sample("GFW WAL", "encoders pairs helper_rows wait_us disk_cpu_us helper_cpu_us")
    wal = sample("GFW WAL mapped", "row_bytes encode_us sync_us")
    if stats["pipeline"]:
        wal.update(wal_compression(lines, stats["blocks"], wal["row_bytes"]))
    prep = preparation(lines, dict(rows=n, blocks=stats["blocks"]), work, wal)
    _, placement = sender_placement(lines, work["encoders"], stats["senders"])
    db = database_costs(lines, stats["blocks"], n, stats["joined"], stats["read_pair"])
    parts = part_counts(lines, n, stats["blocks"]-stats["joined"])
    native = native_checks(lines, stats["blocks"], n)
    require(prep and parts and db and native and db["insert"]["file_syncs"] and
            db["insert"]["dir_syncs"] and parts["enabled"], "missing physical proof")
    windows = rate["queue_history"](stats, 0)
    require(sum(w["rows"] for w in windows) == n and
            sum(w["wal_rows"] for w in windows) + windows[-1]["ram_end"] == n and
            sum(w["ack_rows"] for w in windows) + windows[-1]["disk_end"] + windows[-1]["ram_end"] == n,
            "inconsistent prefix queue history")
    return dict(status="rejected", release_gap=release_gap(stats, pressure, windows), pipeline=stats["pipeline"],
                packet_view=packet_view(lines, prep, n), coalesce=companion_wait(lines, stats), audit=audit,
                stop=stop, pressure=pressure, prepare=prep, placement=placement, windows=windows,
                publication=publication_path(stats), wal=wal,
                inflight=sender_state(stats, windows[-1]), drain=drain_breakdown(stats),
                adjacent=stats["adjacent"], senders=stats["senders"], db=db, parts=parts, native=native)


def result(log, audit, reference, encoders, full):
    require("GFW rejected " not in log and "GFW replay saturated" not in log and "status" not in audit,
            "saturated source cannot pass")
    def counters(prefix):
        lines = [line for line in log.splitlines() if line.startswith(prefix)]
        require(len(lines) == 1, prefix)
        values = rate["fields"](lines[0])
        values.pop("stage", None)
        return {k: int(v) for k, v in values.items()}

    lines = log.splitlines()
    require("GFW VPP smoke verified" in lines and "GFW WAL volume detached" in lines and
            "GFW file pollers=2 cpu=2" in lines, "incomplete isolated run")
    require(lines.count("GFW file db_full=1") == int(full), "wrong database profile")
    settings = [s for s in lines if s.startswith("GFW file merge_base")]
    merge_base = None
    if settings:
        require(full and settings in (["GFW file merge_base=12"], ["GFW file merge_base=24"]),
                "wrong merge selection setting")
        merge_base = int(settings[0].split("=")[1])
    require(re.fullmatch("[0-9a-f]{64}", audit["pcap"]) and audit["pcap"] == reference["pcap"]
            and "GFW loaded image uri " + reference["index"] in lines, "wrong fixture or index")
    r, work = counters("GFW replay rows="), counters("GFW WAL encoders=")
    cpu = counters("GFW file cpu_us=")
    wan, lan, deny = audit["wan"], audit["lan"], audit["deny_rules"]
    n = audit["rows"]
    passes = audit.get("passes", 1)
    if "passes" in audit or "GFW file passes=" in log:
        source = counters("GFW file passes=")
        require("passes" in audit and source == dict(passes=passes, per_pass=reference["packets"]+deny),
                "capture pass mismatch")
    require(1 <= passes <= 32 and n == r["rows"] == r["inserted"] == r["acked"] == wan + lan
            == passes*(reference["packets"]+deny) and min(wan, lan) > 0 and lan == r["lan"]
            and deny == 4096 and r["deny"] == audit["drops"] == deny*passes
            and audit["alerts"] == reference["alerts"]*passes, "decision audit mismatch")
    require(lines.count(f"{n}\t{n}\t{deny*passes}") == 1 and
            f"GFW WAL async acked {n} pending 0 lost 0 uncertain 0 errors 0 " in log, "incomplete WAL or duplicate")
    require(0 < r["peak"] < ring_capacity(log) and work["encoders"] == encoders and
            r["processing_us"] > 0 and r["drain_us"] >= 0 and r["wire_bits"] > 0 and
            cpu["cpu_us"] > 0 and cpu["maxrss_kib"] > 0, "invalid measurements")
    stats = rate["wal_timeline"](log, n, expected_slots=128)
    spread, placement = sender_placement(lines, encoders, stats["senders"])
    require(stats["blocks"] == r["blocks"] and stats["ext4"], "missing segment")
    latency = {}
    for key in ("confirmed", "durable"):
        data = counters("GFW latency stage="+key+" rows=")
        require(data["rows"] == n and not data["invalid"] and
                0 <= data["p50_ms"] <= data["p95_ms"] <= data["p99_ms"] <= data["max_us"]/1000,
                "invalid latency")
        latency[key] = data
    # Measure remaining work from the last published stamp, independently
    # of the polling interval of the process that waits for the full drain.
    blocks = stats["residence"]
    rate["volume_evidence"](log)
    for position, key in enumerate(("durable", "confirmed"), 3):
        data = latency[key]
        data["p99_bounds_us"] = delay_bounds(blocks, data, position)
    last = blocks[-1][2]
    pending_ram = sum(size for size, _, _, durable, _ in blocks if durable > last)
    pending_disk = sum(size for size, _, _, durable, ack in blocks if durable <= last < ack)
    require(pending_ram <= r["peak"] and pending_ram + pending_disk <= n, "invalid backlog")
    windows = rate["queue_history"](stats, 0)
    require(windows[-1]["ram_end"] == pending_ram and windows[-1]["disk_end"] == pending_disk
            and sum(w["wal_rows"] for w in windows)+pending_ram == n
            and sum(w["ack_rows"] for w in windows)+pending_ram+pending_disk == n,
            "inconsistent pre-drain throughput")
    mean = occupancy(stats)
    require(mean["total"] <= (max(b[4] for b in blocks)-blocks[0][1])/1e6, "invalid mean delay")
    costs = database_costs(lines, r["blocks"], n, stats["joined"], stats["read_pair"])
    upload = dict(senders=stats["senders"], read_pair=stats["read_pair"], adjacent=stats["adjacent"], limit=stats["join_limit"], pairs=stats["joined"], rows=stats["joined_rows"])
    parts = part_counts(lines, n, r["blocks"]-stats["joined"])
    require(not parts or costs, "missing query log for physical counters")
    if "passes" in audit and costs:
        require(parts, "missing physical counters for profiled run")
    if passes > 1:
        require(parts and costs and full, "multi-pass replay needs a durable physical audit")
    large = [s for s in lines if s.startswith("GFW WAL pressure")]
    require(not large or large == ["GFW WAL pressure target=65536 budget_ms=160"], "wrong pressure profile")
    delivery = [s for s in lines if s.startswith("GFW delivery ")]
    pressure = None
    if large:
        require(len(delivery) == 1, "missing pressure measurements")
        profile = re.fullmatch(r"GFW delivery mode=bounded target=16384 budget_ms=96 backoffs=(\d+) wait_us=(\d+)",
                               delivery[0])
        require(profile and int(profile[1]) <= r["blocks"], "inconsistent pressure measurements")
        pressure = dict(batches=int(profile[1]), wait_us=int(profile[2]))
    drain = drain_breakdown(stats)
    history = merge_history(lines, stats, parts)
    release = release_breakdown(lines, stats, drain, history)
    require(not history or release, "missing release timestamps")
    io = part_io(lines, parts, history, stats, windows, costs)
    wal = counters("GFW WAL mapped ")
    if io:
        wal.update(wal_compression(lines, r["blocks"], wal["row_bytes"]))
    prep = preparation(lines, r, work, wal)
    return dict(native=native_checks(lines, r["blocks"], n), db=costs, upload=upload, io=io, pipeline=stats["pipeline"],
                packet_view=packet_view(lines, prep, n), publication=publication_path(stats),
                coalesce=companion_wait(lines, stats), inflight=sender_state(stats, windows[-1]),
                storage=storage_evidence(lines, parts, io),
                passes=passes, parts=parts, large=bool(large), pressure=pressure, replay=r, work=work, cpu=cpu, full=full,
                spread=spread, placement=placement, merge_base=merge_base, latency=latency, mean_ms=mean,
                wal=wal, prepare=prep, stages=counters("GFW WAL time "),
                slots=stats["touched"], ram=pending_ram, disk=pending_disk, drain=drain, release=release,
                wal_ms=stats["wal_ms"], ack_ms=stats["ack_ms"], windows=windows,
                wan=wan, lan=lan, drops=deny*passes, alerts=audit["alerts"], pcap=audit["pcap"],
                index=reference["index"], outside=reference["outside_alerts"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("audit", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("--encoders", choices=(1, 2, 4), type=int)
    parser.add_argument("--rejected", action="store_true", help="diagnose a saturated prefix and exit 42")
    parser.add_argument("--passes", type=int, default=1, choices=range(1, 33))
    parser.add_argument("--spread", action="store_true", help="require shared CPUs 4,5,7")
    parser.add_argument("--overlap", action="store_true")
    parser.add_argument("--pipeline", action="store_true")
    parser.add_argument("--coalesce", action="store_true")
    parser.add_argument("--layout", choices=("legacy", "fused", "packets"))
    parser.add_argument("--senders", type=int, default=2, choices=(2, 4))
    parser.add_argument("--placement", choices=tuple(PLACEMENTS))
    parser.add_argument("--large", action="store_true", help="require the 65536-row pressure target")
    parser.add_argument("--merge-base", type=int, choices=(12, 24))
    parser.add_argument("--merges", choices=("paused", "enabled", "observed"))
    parser.add_argument("--full", action="store_true")
    parser.add_argument("--costs", action="store_true")
    parser.add_argument("--tag", choices=("baseline", "sha"), help="require Native counters and check the tag encoder")
    parser.add_argument("--wal-codec", choices=("LZ4", "ZSTD"))
    parser.add_argument("--codec", choices=tuple(CODECS))
    parser.add_argument("--merge-io", choices=tuple(IO_MODES))
    parser.add_argument("--merge-timing", action="store_true")
    parser.add_argument("--release", choices=("fresh", "reuse"))
    parser.add_argument("--join", choices=("all", "small", "adjacent", "adjacent-read"))
    args = parser.parse_args()
    if args.rejected:
        prefix = rejected_prefix(args.log.read_text(), json.loads(args.audit.read_text()),
                                 json.loads(args.reference.read_text().splitlines()[-1]), args.passes)
        require(bool(prefix["pipeline"]) == args.pipeline, "unexpected WAL pipeline")
        print(json.dumps(prefix, sort_keys=True))
        raise SystemExit(42)
    require(args.encoders, "--encoders required for a normal replay")
    proof = result(args.log.read_text(), json.loads(args.audit.read_text()),
                   json.loads(args.reference.read_text().splitlines()[-1]), args.encoders, args.full)
    require(bool(proof["pipeline"]) == args.pipeline, "unexpected WAL pipeline")
    require(proof["passes"] == args.passes, "unexpected pass count")
    require(proof["large"] == args.large, "unexpected pressure mode")
    require(proof["upload"]["senders"] == args.senders, "unexpected WAL sender count")
    if args.spread:
        require(proof["spread"] and not args.placement and not proof["placement"], "shared CPU placement missing")
    if args.placement:
        require(proof["placement"] and proof["placement"]["mode"] == args.placement, "wrong CPU placement")
    if args.merge_base is not None:
        require(proof["merge_base"] == args.merge_base, "unverified merge selection setting")
    if args.merges:
        parts = proof["parts"]
        require(parts and parts["enabled"] == int(args.merges != "paused"), "missing or wrong merge mode")
        if args.merges == "observed":
            require(parts["concurrent"] > 0, "no merge during write and readback")
    require(bool(proof["coalesce"]) == args.coalesce, "missing or unexpected companion wait")
    require(bool(proof["prepare"] and proof["prepare"].get("overlap")) == args.overlap,
            "unexpected or missing digest overlap")
    if args.layout:
        require(proof["prepare"] and proof["prepare"]["layout"] == {"legacy": 1, "fused": 2, "packets": 3}[args.layout],
                "wrong WAL encoder layout")
    if args.wal_codec:
        require(proof["wal"].get("codec") == args.wal_codec, "missing requested WAL codec")
    if args.codec:
        require(proof["storage"] and proof["storage"]["codec"] == args.codec, "missing requested codec")
    if args.merge_io:
        require(proof["io"] and proof["io"]["mode"] == args.merge_io, "missing requested I/O profile")
    if args.merge_timing:
        require(proof["release"] and proof["release"]["merges"], "missing merge timings")
    if args.release:
        require(proof["release"] and proof["release"]["reuse"] == (args.release == "reuse"),
                "unexpected or missing wire buffer profile")
    if args.tag:
        require(proof["native"] and proof["native"]["accelerated"] == int(args.tag == "sha"),
                "unexpected or missing tag encoder")
    require(bool(proof["db"]) == args.costs, "unexpected or missing database profile")
    require(proof["upload"]["read_pair"] == (args.join == "adjacent-read") and
            proof["upload"]["adjacent"] == (args.join in ("adjacent", "adjacent-read")) and
            proof["upload"]["limit"] == (0 if not args.join else 16384 if args.join == "small" else 131072),
            "unexpected or missing combined upload mode")
    print(json.dumps(proof, sort_keys=True))
