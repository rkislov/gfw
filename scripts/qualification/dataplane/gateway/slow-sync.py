#!/usr/bin/env python3
"""Build only the isolated gateway with 40 ms of additional WAL commit latency.

python3 scripts/qualification/dataplane/gateway/slow-sync.py --test
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 python3 scripts/qualification/dataplane/gateway/slow-sync.py /tmp/gfw-gateway-slow

Use the normal isolated gateway launcher with the resulting binary. Check
sync_delay_ms == 40 and delayed_syncs > 0 in /run/gfw-fast/collector.json
after traffic. Counts are per process and per committed packet batch.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
TRAFFIC = ROOT / "internal/traffic"

HOOK = '''package traffic

import (
    "sync/atomic"
    "time"
)

const LabSyncDelayMS = 40
var LabDelayedSyncs atomic.Uint64
var LabDelayedRows atomic.Uint64

// Both small inline rows and external segments publish at this fence.
// Preserve commit errors and never delay export acknowledgments.
func labWALSync(err error, audit bool, rows int) error {
    if err == nil && audit {
        time.Sleep(LabSyncDelayMS * time.Millisecond)
        LabDelayedRows.Add(uint64(rows))
        LabDelayedSyncs.Add(1)
    }
    return err
}
'''

TEST = '''package traffic

import (
    "errors"
    "testing"
    "time"
)

func TestLabWALSync(t *testing.T) {
    failure := errors.New("commit failed")
    if labWALSync(failure,true,2) != failure || labWALSync(nil,false,3) != nil {
        t.Fatal("commit result changed")
    }
    if LabDelayedSyncs.Load() != 0 || LabDelayedRows.Load() != 0 {
        t.Fatal("non-audit or failed commit was counted")
    }
    for i, size := range []int{1, 8192} {
        before := time.Now()
        if err := labWALSync(nil,true,size); err != nil { t.Fatal(err) }
        if elapsed := time.Since(before); elapsed < 40*time.Millisecond {
            t.Fatalf("premature WAL confirmation: %s", elapsed)
        }
        if LabDelayedSyncs.Load() != uint64(i+1) { t.Fatal("incorrect batch count") }
    }
    if LabDelayedRows.Load() != 8193 { t.Fatal("incorrect row count") }
}
'''


def once(src, old, new):
    if src.count(old) != 1:
        raise SystemExit(f"unexpected source layout, refusing overlay at {old!r}")
    return src.replace(old, new)


def build(tmp, output):
    wal = TRAFFIC / "spool.go"
    main = HERE / "main_linux.go"
    # Instrument the common publication path, including inline SQLite rows.
    anchor = "beforeSync := time.Now()\n\tif err = tx.Commit(); err == nil {"
    publish = once(wal.read_text(), anchor, anchor.replace("tx.Commit()", "labWALSync(tx.Commit(), audit, written)"))
    gateway = once(main.read_text(), "traffic.Status\n\t}{time.Now().Unix(), confirmed, recovered, st}",
                   'traffic.Status\nDelayedSyncs uint64 `json:"delayed_syncs"`\n'
                   'DelayedRows uint64 `json:"delayed_rows"`\n'
                   'SyncDelayMS int `json:"sync_delay_ms"`\n'
                   '}{time.Now().Unix(), confirmed, recovered, st, '
                   'traffic.LabDelayedSyncs.Load(), traffic.LabDelayedRows.Load(), traffic.LabSyncDelayMS}')
    files = {wal: publish, main: gateway}
    extra = {TRAFFIC / "lab_wal_delay.go": HOOK}
    if output is None:
        extra[TRAFFIC / "lab_wal_delay_test.go"] = TEST
    for path in extra:
        if path.exists():
            raise SystemExit(f"overlay target already exists: {path}")
    replacements = {}
    for path, text in {**files, **extra}.items():
        target = tmp / path.name
        target.write_text(text)
        replacements[str(path)] = str(target)
    overlay = tmp / "overlay.json"
    overlay.write_text(json.dumps({"Replace": replacements}))
    flags = ["-buildvcs=false", "-mod=readonly", "-overlay", str(overlay)]
    env = dict(os.environ, GOPROXY="off")
    if output is None:
        args = ["test", *flags, "-count=1", "-run", "^TestLabWALSync$", "-v", "./internal/traffic"]
    else:
        args = ["build", *flags, "-trimpath", "-o", str(output.resolve()), "./scripts/qualification/dataplane/gateway"]
    subprocess.run(["go", *args], cwd=ROOT, env=env, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--test", action="store_true")
    mode.add_argument("output", nargs="?", type=Path)
    with tempfile.TemporaryDirectory(prefix="gfw-sync-") as directory:
        build(Path(directory), parser.parse_args().output)
