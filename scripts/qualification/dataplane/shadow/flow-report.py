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


def database_costs(lines, blocks, rows, joined=0):
    """Only synchronous inserts and their byte-for-byte readbacks from a private DB."""
    keys = ("requests", "rows", "elapsed_ms", "user_us", "system_us", "cpu_wait_us", "io_wait_us",
            "delayed_ms", "file_syncs", "file_sync_us", "dir_syncs", "dir_sync_us", "parts")
    out = {}
    for line in lines:
        if not line.startswith("GFW file db_cost"):
            continue
        row = line.split("\t")
        require(len(row) == len(keys)+2 and row[0] == "GFW file db_cost" and
                row[1] in ("insert", "verify") and row[1] not in out and
                all(re.fullmatch(r"[0-9]+", v) for v in row[2:]), "invalid database counters")
        item = dict(zip(keys, map(int, row[2:])))
        expected = blocks-joined if row[1] == "insert" else blocks
        require(item["requests"] == expected and item["rows"] == rows, "database query count mismatch")
        out[row[1]] = item
    require(not out or set(out) == {"insert", "verify"}, "missing database stage")
    return out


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


def result(log, audit, reference, encoders, full):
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
    spread = "GFW file db_spread=1" in lines
    require(spread == ("GFW file senders=2 cpus=4,5,7" in lines), "incomplete CPU placement")
    require(re.fullmatch("[0-9a-f]{64}", audit["pcap"]) and audit["pcap"] == reference["pcap"]
            and "GFW loaded image uri " + reference["index"] in lines, "wrong fixture or index")
    r, work = counters("GFW replay rows="), counters("GFW WAL encoders=")
    cpu = counters("GFW file cpu_us=")
    wan, lan, deny = audit["wan"], audit["lan"], audit["deny_rules"]
    n = audit["rows"]
    require(n == r["rows"] == r["inserted"] == r["acked"] == wan + lan == reference["packets"] + deny
            and min(wan, lan) > 0 and lan == r["lan"] and r["deny"] == audit["drops"] == deny == 4096
            and audit["alerts"] == reference["alerts"], "decision audit mismatch")
    require(lines.count(f"{n}\t{n}\t{deny}") == 1 and
            f"GFW WAL async acked {n} pending 0 lost 0 uncertain 0 errors 0 " in log, "incomplete WAL or duplicate")
    require(0 < r["peak"] < 524288 and work["encoders"] == encoders and
            r["processing_us"] > 0 and r["drain_us"] >= 0 and r["wire_bits"] > 0 and
            cpu["cpu_us"] > 0 and cpu["maxrss_kib"] > 0, "invalid measurements")
    stats = rate["wal_timeline"](log, n, expected_slots=128)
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
    last = blocks[-1][2]
    pending_ram = sum(size for size, _, _, durable, _ in blocks if durable > last)
    pending_disk = sum(size for size, _, _, durable, ack in blocks if durable <= last < ack)
    require(pending_ram <= r["peak"] and pending_ram + pending_disk <= n, "invalid backlog")
    windows = rate["queue_history"](stats, 0)
    mean = occupancy(stats)
    require(mean["total"] <= (max(b[4] for b in blocks)-blocks[0][1])/1e6, "invalid mean delay")
    costs = database_costs(lines, r["blocks"], n, stats["joined"])
    upload = dict(limit=stats["join_limit"], pairs=stats["joined"], rows=stats["joined_rows"])
    return dict(native=native_checks(lines, r["blocks"], n), db=costs, upload=upload, replay=r, work=work, cpu=cpu, full=full, spread=spread, latency=latency, mean_ms=mean,
                wal=counters("GFW WAL mapped "), stages=counters("GFW WAL time "),
                slots=stats["touched"], ram=pending_ram, disk=pending_disk,
                wal_ms=stats["wal_ms"], ack_ms=stats["ack_ms"], windows=windows,
                wan=wan, lan=lan, drops=deny, alerts=audit["alerts"], pcap=audit["pcap"],
                index=reference["index"], outside=reference["outside_alerts"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("audit", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("--encoders", required=True, choices=(1, 2), type=int)
    parser.add_argument("--full", action="store_true")
    parser.add_argument("--costs", action="store_true")
    parser.add_argument("--tag", choices=("baseline", "sha"), help="require Native counters and check the tag encoder")
    parser.add_argument("--join", choices=("all", "small"))
    args = parser.parse_args()
    proof = result(args.log.read_text(), json.loads(args.audit.read_text()),
                   json.loads(args.reference.read_text().splitlines()[-1]), args.encoders, args.full)
    if args.tag:
        require(proof["native"] and proof["native"]["accelerated"] == int(args.tag == "sha"),
                "unexpected or missing tag encoder")
    require(bool(proof["db"]) == args.costs, "unexpected or missing database profile")
    require(proof["upload"]["limit"] == {None: 0, "all": 131072, "small": 16384}[args.join],
            "unexpected or missing combined upload mode")
    print(json.dumps(proof, sort_keys=True))
