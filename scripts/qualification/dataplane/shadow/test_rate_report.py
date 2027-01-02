import io
import json
import re
import runpy
import unittest
from contextlib import redirect_stdout
from pathlib import Path


module = runpy.run_path(str(Path(__file__).with_name("rate-report.py")))
report = module["report"]
source_evidence = module["source_evidence"]


def fixture(seconds=5, tags=()):
    q = 1000000000*seconds//11424
    ms = seconds*1000
    speed = f"{q*11424/(seconds*1e6):.3f}"
    counters = " ".join(
        f"{d}_tx={q} {d}_unique={q} {d}_complete_flows=64 "
        f"{d}_live_mbps={speed} {d}_avg_mbps={speed} " +
        " ".join(f"{d}_{k}=0" for k in "lost dup extra bad peer txerr rxerr".split())
        for d in "qr")
    line = f"mbps=1000 seconds={seconds} planned={q} unsent=0 send_ms={ms} total_ms={ms} drain_ms=0 drain_timeout=0 client_pending=0 server_pending=0 flows=64 nat_flows=64 nat_errors=0 client_udp_drops=0 server_udp_drops=0 live_queries={q} live_replies={q} tail_queries=0 tail_replies=0 {counters}"
    identity = ""
    if tags:
        line = "\n".join(f"{line} tag={tag}" for tag in tags)
        q *= len(tags)
        identity = (f"    direct_linux_test.go:618: direct identity tags={len(tags)} flows=64 "
                    f"wan_tx={q} wan_verified={q} lan_tx={q} lan_verified={q} "
                    "duplicates=0 missing=0 unexpected=0\n")
    wan, lan = q+10014, q+11
    n = wan + lan
    return f"""{line}
GFW WAL async acked {n} pending 0 lost 0 uncertain 0 errors 0 peak 1
Collector drained elapsed_ms={ms} confirmed={n} peak_ram_rows=5
    direct_linux_test.go:131: direct committed VPP={n} ClickHouse={n} lan={lan} wan={wan} unique serials verified
    direct_linux_test.go:131: direct DNS flows=64 wan_tx={q} wan_logged={q} wan_received={q} lan_tx={q} lan_logged={q} lan_received={q} wrong_flow_counts=0 missing_controls=0 unexpected_traces=0 partial_id_sets=[false false]
    direct_linux_test.go:131: direct reconciled {n} unique VPP IDs, lan={lan} wan={wan} egress={n-9691} deny=9691, ACL=10000 specials=10
checked input={n} deny=9691 ips={n-9691} blocked=2 returned={n-9693}
""" + identity


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.data = """GFW WAL reserve bytes=8589934592 allocated=8589938688
GFW WAL volume ext4 backing=254:2 loop=7:0 direct=1
GFW DB layout=sync base=12 wide=67108864 fsync=1
GFW part\tNewPart\ta\t1000000\t5\t20\t1800\t0
GFW part\tNewPart\tb\t1150000\t4\t10\t950\t0
GFW part\tMergePartsStart\tc\t1250000\t0\t0\t0\t0
GFW part\tMergeParts\tc\t1650000\t400\t30\t2300\t0
ClickHouse parts\tNewPart\t2\t30\t9\t5
ClickHouse parts\tMergeParts\t1\t30\t400\t400
GFW active\tCompact\t1\t30\t2300
GFW WAL volume detached
"""
        for i in range(3):
            def stats(depth):
                return dict(writes=i, sectors=i*2048, write_ms=3*i, weighted_ms=1000*i*depth)
            row = dict(wall_us=(i+1)*1000000, monotonic_s=i, elapsed_s=i, wal_device=stats(1),
                       backing_device=stats(4), db_wbytes={"254:0": (1 << 20)*i})
            self.data += "GFW load " + json.dumps(row) + "\n"

    def test_weighted_backlog(self):
        occupancy = module["durable_occupancy"]
        data = dict(blocks=4, sampled=4, residence=[
            (5, 1, 5, 6, 14), (20, 10, 11, 15, 35),
            (10, 11, 20, 21, 33), (8, 29, 40, 42, 44)])
        # [10,20) includes the old control block for 4 ticks.
        self.assertEqual(occupancy(data, 5), [12, 29, 13])
        self.assertIsNone(occupancy(data, 43))
        self.assertIsNone(occupancy(dict(data, sampled=3), 5))

    def test_attribution(self):
        data = module["storage_evidence"](self.data, 30, "sync", True)
        self.assertEqual((data["active"], data["merges"], data["merged_rows"], data["new"]), (1, 1, 30, 2))
        self.assertEqual(data["intervals"][0], dict(end=1, mb=1, depth=4, db=1, wal=1, merges=1))
        self.assertEqual(data["intervals"][1]["merges"], 0)

    def test_full_requires_merge_confirmation(self):
        full = self.data.replace("layout=sync", "layout=full")
        for marker in ("", "GFW DB merge_fsync_rows=0\n"):
            with self.assertRaises(ValueError):
                module["part_evidence"](full+marker, 30, "full")
        self.assertEqual(module["part_evidence"](full+"GFW DB merge_fsync_rows=1\n", 30, "full")["new"], 2)

    def test_invalid_entire_run(self):
        for a,b in (("allocated=8589938688","allocated=32"), ("loop=7:0","loop=254:2"), ("direct=1","direct=0"),
                    ("volume detached","still mounted"), ("fsync=1","fsync=0"), ("MergePartsStart","NewPart"),
                    ("Compact\t1\t30","Wide\t1\t29"), ("\t1800\t0","\t1800\t1"),
                    ("\t400\t30\t2300","\t400\t40\t2300"), ('"wall_us": 2000000', '"wall_us": 2600000'),
                    ('"254:0": 2097152','"254:0": 0'), ("backing_device","absent")):
            with self.subTest(field=a), self.assertRaises(ValueError):
                module["storage_evidence"](self.data.replace(a,b), 30, "sync", True)


class PortTests(unittest.TestCase):
    def setUp(self):
        source = "target=100 seconds=5 tag=45fee4be planned=43767 outer_flows=4"
        def tap(dev):
            ids = "".join(f"port_ids direction={d} unique=43767 missing=0 repeats=0 "
                          "first_missing=- first_repeat=-1\n" for d in ("query", "reply"))
            rtt = ("port_rtt samples=43767 reversed=0 p50_us=204 p99_us=2139 max_us=7117\n"
                   if dev == "eth1" else "")
            return (f"port_ready dev={dev} tag=45fee4be planned=43767\n{ids}{rtt}"
                    f"port_end dev={dev} tag=45fee4be planned=43767 frames=87534 joined=0 "
                    "invalid=0 captured=87534 filtered=87534 dropped=0 seconds=20.022\nport_ok\n")
        self.trial = [source, tap("eth1"), tap("eth2"), "eth1_exit 0 eth2_exit 0\n"]

    def test_both_ports(self):
        with redirect_stdout(io.StringIO()) as out:
            module["port_evidence"](*self.trial)
        self.assertIn("p99 2.139", out.getvalue())

    def test_isolate_failed_observation(self):
        trial = self.trial.copy()
        trial[2] = trial[2].replace("dropped=0", "dropped=1")
        with redirect_stdout(io.StringIO()) as out:
            module["failed_ports"](*trial)
        self.assertIn("захват неполный", out.getvalue())
        self.assertNotIn("eth1 → eth2", out.getvalue())
        trial[2] = self.trial[2].replace("87534", "87533").replace(
            "unique=43767 missing=0", "unique=43766 missing=1", 1).replace("first_missing=-", "first_missing=45", 1)
        with redirect_stdout(io.StringIO()) as out:
            module["failed_ports"](*trial)
        self.assertIn("43767 → 43766", out.getvalue())
        self.assertIn("пропуски 45", out.getvalue())

    def test_incomplete(self):
        for i, orig, replacement in (
                (0, "target=100", "target=99"), (0, "45fee4be", "45fee4bf"),
                (1, "unique=43767", "unique=43766"), (1, "missing=0", "missing=1"),
                (1, "samples=43767", "samples=43766"), (1, "p50_us=204", "p50_us=8000"),
                (1, "reversed=0", "reversed=1"), (1, "eth1", "eth2"),
                (2, "reply", "query"), (2, "repeats=0", "repeats=1"),
                (2, "invalid=0", "invalid=1"), (2, "dropped=0", "dropped=1"),
                (2, "filtered=87534", "filtered=87535"), (2, "captured=87534", "captured=87533"),
                (2, "joined=0", "joined=1"), (2, "port_ok", ""), (2, "45fee4be", "45fee4bf"),
                (3, "eth1_exit 0", "eth1_exit 1"), (3, "eth2_exit 0", "eth2_exit 1")):
            args = list(self.trial)
            args[i] = args[i].replace(orig, replacement, 1)
            with self.subTest(field=orig), self.assertRaises(ValueError):
                module["port_evidence"](*args)

    def test_external_gso_ledger(self):
        trial = dict(mbps=1000, seconds=5, planned=437675, relay_tx=437675, outer_flows=4)
        sender = """Trial 1000:5
guard=ok queue=0
source_gso group=4 datagrams=437675 calls=109419 cpu_us=4096894
rx_window=1 from_ms=0 window_ms=5000 unique=437675 window_mbps=1000.000
target=1000 seconds=5 tag=00000abc planned=437675 sent=437675 received=437675 outer_flows=4 missing=0 dup=0 invalid=0 extra=0 stopped=0 live_replies=437675 send_ms=5000 total_ms=5000 tx_mbps=1000.000 live_mbps=1000.000 rx_mbps=1000.000
guard=ok queue=0
sender_exit 0 relay_exit 0
"""
        with redirect_stdout(io.StringIO()):
            source_evidence(sender, {"00000abc": trial})
            native = sender.replace("source_gso group=4 datagrams=437675 calls=109419 cpu_us=4096894",
                "source_native datagrams=437675 tx_calls=70001 tx_cpu_us=1023456\n"
                "receiver_native datagrams=437675 rx_calls=80001 rx_cpu_us=923456")
            source_evidence(native, {"00000abc": trial}, True)
            with self.assertRaises(ValueError):
                source_evidence(sender, {"00000abc": trial}, True)
            for old, new in (("tx_calls=70001", "tx_calls=50000"), ("80001", "10000"),
                             ("1023456", "0"), ("923456", "9000000"), ("receiver_native", "missing"),
                             ("datagrams=437675", "datagrams=437674"), ("rx_calls", "lost"),
                             ("source_native", "source_gso group=4\nsource_native")):
                with self.subTest(field=old), self.assertRaises(ValueError):
                    source_evidence(native.replace(old, new), {"00000abc": trial}, True)
            adaptive = sender.replace("group=4", "group=auto").replace(
                "109419 cpu_us=4096894", "108419 cpu_us=4096894 merged=1000")
            source_evidence(adaptive, {"00000abc": trial})
            for new in ("", " merged=999", " merged=1001"):
                with self.assertRaises(ValueError):
                    source_evidence(adaptive.replace(" merged=1000", new), {"00000abc": trial})
            for old, new in (("109419", "109418"), ("group=4", "group=8"),
                             ("4096894", "7000000"), ("datagrams=437675", "datagrams=437674")):
                with self.assertRaises(ValueError):
                    source_evidence(sender.replace(old, new), {"00000abc": trial})


class DeliveryTests(unittest.TestCase):
    def test_histograms(self):
        verify = module["delivery_evidence"]
        self.assertIsNone(verify("", 100))
        sample = ("GFW requested delivery bounded\n"
                  "GFW delivery mode=bounded target=16384 budget_ms=96 backoffs=3 wait_us=2222\n"
                  "GFW latency stage=durable rows=100 invalid=0 p50_ms=50 p95_ms=88 p99_ms=92 max_us=99000 ge4096=0\n"
                  "GFW latency stage=confirmed rows=100 invalid=0 p50_ms=81 p95_ms=117 p99_ms=133 max_us=154001 ge4096=0\n")
        result = verify(sample, 100, "bounded")
        self.assertEqual(result["durable"], (50, 88, 92, 99000, 0))
        self.assertEqual(result["confirmed"], (81, 117, 133, 154001, 0))
        control = sample.replace("bounded", "measure").replace("16384", "32768").replace("96 ", "160 ")
        control = control.replace("backoffs=3 wait_us=2222", "backoffs=0 wait_us=0")
        self.assertEqual(verify(control, 100, "measure"), result)
        adaptive = sample.replace("bounded", "adaptive").replace("16384", "24576").replace("96 ", "128 ")
        self.assertEqual(verify(adaptive, 100, "adaptive"), result)
        with self.assertRaises(ValueError):
            verify(adaptive.replace("24576","16384"), 100, "adaptive")
        slow = sample.replace("133 max_us=154001 ge4096=0", "4096 max_us=6000000 ge4096=2")
        self.assertEqual(verify(slow, 100)["confirmed"][2], 4096)
        for bad in ("", sample+sample, control, slow.replace("ge4096=2","ge4096=1"),
                    sample.replace("durable", "confirmed"), sample.replace("96 ", "95 "),
                    sample.replace("invalid=0", "invalid=1"), sample.replace("rows=100", "rows=99", 1),
                    sample.replace("81 ", "42 "), sample.replace("117 ", "140 "),
                    sample.replace("154001", "127000"), sample.replace("ge4096=0", "ge4096=1"),
                    sample.replace("requested delivery bounded", "requested delivery measure")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                verify(bad, 100, "bounded")


class PreparationTests(unittest.TestCase):
    def setUp(self):
        self.measure = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))["preparation"]
        self.line = ("GFW replay prepare layout=2 rows=2048 blocks=4 columns_ns=7000 codec_ns=3000"
                     " digest_ns=2000 encode_ns=12000 sync_ns=5999 helper_rows=512")
        self.overlap = "GFW replay overlap blocks=2 rows=1024 cpu_ns=7777 wait_ns=900"
        self.data = (dict(rows=2048, blocks=4), dict(encoders=2, pairs=1, helper_rows=512),
                     dict(encode_us=12, sync_us=5, compressed=4))

    def test_digest_accounting(self):
        self.assertIsNone(self.measure([], *self.data))
        old = self.measure([self.line.replace("layout=2", "layout=1")], *self.data)
        self.assertNotIn("overlap", old)
        self.assertEqual(self.measure([self.line.replace("layout=2", "layout=3")], *self.data)["layout"], 3)
        self.assertEqual(self.measure([self.line, self.overlap], *self.data)["overlap"]["rows"], 1024)

    def test_reject_inconsistent_breakdown(self):
        for before, after in (("layout=2", "layout=4"), ("7000", "7001"), ("5999", "6000"),
                              ("2048", "2047"), ("512", "0"), ("blocks=4", "blocks=3")):
            with self.subTest(field=before), self.assertRaises(ValueError):
                self.measure([self.line.replace(before, after)], *self.data)
        for lines in ([self.line]*2, [self.overlap], [self.line, self.overlap, self.overlap]):
            with self.assertRaises(ValueError):
                self.measure(lines, *self.data)

    def test_reject_inconsistent_overlap(self):
        for before, after in (("900", "2001"), ("blocks=2", "blocks=3"), ("7777", "0"),
                              ("1024", "1600"), ("1024", "250"), ("rows=", "unverified=")):
            with self.subTest(field=before), self.assertRaises(ValueError):
                self.measure([self.line, self.overlap.replace(before, after)], *self.data)


class TimelineTests(unittest.TestCase):
    def test_tail_bounds_cover_out_of_order_ack_and_overflow_bin(self):
        bounds = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))["delay_bounds"]
        blocks = [(2, 0, 50000000, 60000000, 5100000000),
                  (98, 60000000, 61000000, 64000000, 71000000)]
        item = dict(rows=100, p50_ms=10, p95_ms=11, p99_ms=4096, ge4096=2, max_us=5100000)
        self.assertEqual(bounds(blocks, item, 4), (5050000, 5100000))
        good = dict(item, p50_ms=3, p95_ms=4, p99_ms=60, max_us=60000, ge4096=0)
        self.assertEqual(bounds(blocks, good, 3), (60000, 60000))
        for bad in (dict(item, ge4096=1), dict(item, max_us=5200000),
                    dict(item, p95_ms=4096), dict(item, p99_ms=4000)):
            with self.assertRaises(ValueError):
                bounds(blocks, bad, 4)

    def test_replacing_tree_does_not_hide_duplicates_or_interrupted_merges(self):
        check = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))["part_counts"]
        def line(*values):
            return "GFW file db_parts\t"+"\t".join(map(str, values))
        active = line(1, 2, 4, 1, 1, 1, 2, 4, 4, 1, 600, 370, 0, 1, 4)
        paused = line(0, 2, 4, 0, 0, 0, 0, 0, 0, 0, 600, 0, 0, 2, 4)
        self.assertEqual(check([active], 4, 2)["concurrent"], 1)
        self.assertEqual(check([paused], 4, 2)["active"], 2)
        self.assertIsNone(check([], 4, 2))
        for bad in ([active, paused], [active+"\t1"], [active.replace("600", "-1")],
                    [line(1, 2, 5, 1, 1, 1, 2, 5, 4, 1, 665, 346, 0, 1, 4)],
                    [line(1, 2, 4, 1, 0, 0, 0, 0, 0, 0, 600, 0, 0, 2, 4)],
                    [line(1, 2, 4, 1, 1, 1, 2, 5, 4, 1, 600, 370, 0, 1, 4)],
                    [line(0, 2, 4, 1, 1, 1, 2, 4, 4, 1, 600, 370, 0, 1, 4)],
                    [line(1, 2, 4, 1, 1, 1, 2, 4, 4, 1, 600, 370, 1, 1, 4)],
                    [line(1, 2, 4, 1, 1, 1, 2, 4, 4, 1, 600, 370, 0, 2, 4)]):
            with self.assertRaises(ValueError):
                check(bad, 4, 2)

    def test_native_readback_accounts_for_each_block_and_row(self):
        check = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))["native_checks"]
        line = "GFW WAL native accelerated=1 exact_blocks=1 exact_rows=5 split_blocks=2 split_rows=45"
        self.assertIsNone(check([], 3, 50))
        self.assertEqual(check([line], 3, 50)["exact_rows"], 5)
        for invalid in ([line, line], [line+" unexpected"], [line.replace("=1 ", "=3 ", 1)],
                        [line.replace("=45", "=44")], [line.replace("blocks=2", "blocks=0")],
                        [line.replace("=5 ", "=47 ").replace("=45", "=3")]):
            with self.assertRaises(ValueError):
                check(invalid, 3, 50)

    def test_isolated_database_profile_checks_both_stages(self):
        costs = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))["database_costs"]
        write = "GFW file db_cost\tinsert\t2\t19" + "\t1"*11
        read = write.replace("insert", "verify")
        self.assertEqual(costs([write,read], 2, 19)["insert"]["requests"], 2)
        for invalid in ([write], [write, read, read], [write, read[:-2]],
                        [write, read.replace("19", "18")], [write.replace("2", "3"), read]):
            with self.assertRaises(ValueError):
                costs(invalid, 2, 19)

    def test_upload_cpu_placement_requires_the_same_tasks_and_masks(self):
        check = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))["sender_placement"]
        self.assertEqual(check([], 1, 2), (False, None))
        legacy = ["GFW file db_spread=1", "GFW file senders=2 cpus=4,5,7"]
        self.assertEqual(check(legacy, 2, 2), (True, None))
        for mode, db, cpu in (("helper", "4,5,7", "3"), ("shared", "4,5,7", "4,5,7"),
                              ("elastic", "3,4,5,7", "3,4,5,7")):
            for n in (2, 4):
                lines = [f"GFW file placement={mode} db={db}", f"GFW file senders={n} cpus={cpu}"]
                lines += [f"GFW file sender begin {i+1} 20 12 3" for i in range(n)]
                lines += [f"GFW file sender drain {i+1} 25 14 4" for i in reversed(range(n))]
                spread, proof = check(lines, 2, n)
                self.assertTrue(spread)
                self.assertEqual(proof["threads"], [dict(cpu_ns=5, wait_ns=2, slices=1)]*n)
                for bad in (lines[1:], lines+legacy, lines[:-1], lines+[lines[-1]],
                            [lines[0]+",0"]+lines[1:], [lines[0], lines[1]+",0"]+lines[2:],
                            lines[:-1]+[lines[-2]], lines[:-1]+[lines[-1].replace("25", "10")]):
                    with self.assertRaises(ValueError):
                        check(bad, 2, n)
                with self.assertRaises(ValueError):
                    check(lines, 2, 6-n)

    def test_companion_wait_tied_to_real_pairs(self):
        check = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))["companion_wait"]
        stats = dict(adjacent=True, blocks=5, joined=2)
        line = "GFW replay coalesce budget_ms=120 tries=3 hits=2 wait_ns=456"
        self.assertIsNone(check([], stats))
        self.assertEqual(check([line], stats)["tries"], 3)
        for bad in ([line]*2, [line.replace("120", "121")], [line.replace("456", "0")],
                    [line.replace("hits=2", "hits=1")], [line.replace("hits=2", "hits=3")]):
            with self.assertRaises(ValueError):
                check(bad, stats)
        with self.assertRaises(ValueError):
            check([line], dict(stats, adjacent=False))

    def test_priority_placement_requires_effective_weights(self):
        check = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))["sender_placement"]
        lines = ["GFW file placement=priority db=3,4,5,7", "GFW file senders=4 cpus=4,5,7"]
        lines += [f"GFW file sender begin {i+1} 20 12 3" for i in range(4)]
        lines += [f"GFW file sender drain {i+1} 25 14 4" for i in reversed(range(4))]
        weights = ["GFW file db_weight=100", "GFW file vpp_weight=625"]
        self.assertEqual(check(lines+weights, 2, 4)[1]["vpp_weight"], 625)
        for bad in (weights[:1], weights[1:], weights[::-1], weights*2, [],
                    [weights[0], "GFW file vpp_weight=100"], [weights[0], "GFW file vpp_weight=10001"]):
            with self.assertRaises(ValueError):
                check(lines+bad, 2, 4)

    def test_single_block_stripe_rotates_every_segment(self):
        verify = module["wal_timeline"]
        head = ("GFW WAL uploaders=4\nGFW WAL stripe=single\n"
                "GFW drain last=8 durable=13 confirmed=31 segments=8 limit=65536\nGFW page begin=0 end=8\n")
        for i in range(8):
            a = i+1
            start = (16, 17, 18, 19, 20, 21, 22, 27)[i]
            head += "GFW segment " + " ".join(map(str, [i, 1, a, a, a+4, a+4, a+4, a+4, a+5,
                                                         *range(start, start+5)])) + " ram_ns=5\n"
        stats = verify(head, 8)
        self.assertEqual((stats["senders"], stats["adjacent"], stats["joined"]), (4, False, 0))
        for bad in (head.replace("20 21 22 23 24 ram_ns", "19 20 21 22 23 ram_ns"),
                    head.replace("GFW WAL stripe=single\n", ""), head.split("\n",1)[1],
                    "GFW WAL stripe=single\n"+head, "GFW WAL joined=0 joined_rows=0 limit_rows=131072\n"+head):
            with self.assertRaises(ValueError):
                verify(bad, 8)

    def test_publication_path_clips_paired_cpu_work_and_final_sync(self):
        path = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))["publication_path"]
        # Blocks 1 and 2 start at t=5. Block 2 finishes encoding by
        # t=11 while block 1 doesn't finish publishing until t=13.
        stats = {"residence": [(3, 1, 2, 13, 30), (2, 3, 5, 16, 40), (3, 7, 23, 38, 50)],
                 "phases": {"подготовка": [1e-6]*3, "кодирование": [3e-6, 5e-6, 4e-6],
                            "синхронизация": [3e-6, 4e-6, 8e-6], "публикация": [1e-6, 1e-6, 2e-6]}}
        self.assertEqual(path(stats), dict(duration_ns=22, longest_gap_ns=12,
                         stages_ns=dict(dispatch=11, setup=1, encode=3, sync=5, publish=2)))
        stats["residence"].append((2, 27, 31, 48, 51))
        for values in stats["phases"].values():
            values.append(1e-6)
        self.assertEqual(path(stats)["stages_ns"]["sync"], 8)
        stats["phases"]["подготовка"][0] = 100
        with self.assertRaises(ValueError):
            path(stats)

    def test_saturated_ring_may_hold_only_one_already_synced_block(self):
        measure = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))["release_gap"]
        stats = {"residence": [(3, 1, 2, 6, 12), (2, 3, 4, 9, 14), (3, 5, 10, 13, 16)]}
        for frontier, gap in ((3, 2), (5, 0)):
            self.assertEqual(measure(stats, {"durable": frontier}, [{"wal_rows": 3}, {"wal_rows": 2}]),
                             dict(released=frontier, synced=5, pending=gap, next_block=2 if gap else 3))
        for frontier, synced in ((0, 5), (1, 5), (3, 4), (3, 3), (5, 8), (8, 8)):
            with self.assertRaises(ValueError):
                measure(stats, {"durable": frontier}, [{"wal_rows": synced}])

    def test_inflight_snapshot_counts_joint_rows_and_phase_boundaries(self):
        flow = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))
        costs = ("распаковка и проверка", "INSERT", "сверка", "удаление")
        snapshot = flow["sender_state"]
        stats = {"taken": [7, 7, 9, 10, 11, 12, 14],
                 "residence": [(3, 1, 1, 4, 11), (4, 2, 2, 4, 11), (5, 3, 3, 5, 13),
                               (6, 4, 4, 6, 14), (7, 5, 5, 7, 15), (8, 6, 6, 8, 16), (9, 10, 10, 13, 18)],
                 "phases": {name: [1e-6]*7 for name in costs}}
        w = dict(inflight_end=18, waiting_end=15, disk_end=33)
        self.assertEqual(snapshot(stats, w), dict(unpack=6, insert=5, readback=0, unlink=7))
        for key in w:
            with self.assertRaisesRegex(ValueError, "balance"):
                snapshot(stats, {**w, key: w[key]+1})
        stats["phases"]["INSERT"][0] *= 2
        with self.assertRaisesRegex(ValueError, "timing"):
            snapshot(stats, w)

    def test_four_uploaders_keep_inflight_pairs_independent(self):
        verify = module["wal_timeline"]
        flow = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))
        head = ("GFW WAL uploaders=4\nGFW WAL adjacent=1\nGFW WAL joined=4 joined_rows=8 limit_rows=131072\n"
                "GFW drain last=8 durable=13 confirmed=31 segments=8 limit=65536\nGFW page begin=0 end=8\n")
        # Lane 2 starts before lane 0 finishes. Lane 3 returns the last ACK.
        for i in range(8):
            a = i+1
            start = (16, 17, 18, 27)[i//2]
            head += "GFW segment " + " ".join(map(str, [i, 1, a, a, a+4, a+4, a+4, a+4, a+5,
                                                         *range(start, start+5)])) + " ram_ns=5\n"
        stats = verify(head, 8)
        self.assertEqual(stats["senders"], 4)
        self.assertEqual(flow["drain_breakdown"](stats)["lane"], 3)
        for bad in (head.split("\n", 1)[1], head.replace("uploaders=4", "uploaders=3"),
                    head.replace("GFW WAL adjacent=1\n", ""), "GFW WAL uploaders=4\n"+head):
            with self.assertRaises(ValueError):
                verify(bad, 8)

    def test_adjacent_upload_preserves_lane_boundaries(self):
        verify = module["wal_timeline"]
        log = ("GFW WAL adjacent=1\nGFW WAL joined=1 joined_rows=2 limit_rows=131072\n"
               "GFW drain last=5 durable=18 confirmed=32 segments=5 limit=65536\n"
               "GFW page begin=0 end=5\n"
               "GFW segment 0 1 1 1 5 5 5 5 6 12 13 14 15 16 ram_ns=5\n"
               "GFW segment 1 1 2 2 6 6 6 6 7 12 13 14 15 16 ram_ns=5\n"
               "GFW segment 2 1 3 3 7 7 7 7 8 9 10 11 12 13 ram_ns=5\n"
               "GFW segment 3 1 4 4 8 8 8 8 9 14 15 16 17 18 ram_ns=5\n"
               "GFW segment 4 1 5 5 9 9 9 9 18 20 21 22 23 32 ram_ns=13\n")
        stats = verify(log, 5)
        self.assertTrue(stats["adjacent"])
        read = "GFW WAL paired_reads=1 paired_read_rows=2\n"
        self.assertFalse(stats["read_pair"])
        self.assertTrue(verify(read+log, 5)["read_pair"])
        for bad in (read+read+log, read.replace("reads=1", "reads=0")+log,
                    read.replace("rows=2", "rows=1")+log, read+log.split("\n", 1)[1]):
            with self.assertRaises(ValueError):
                verify(bad, 5)
        self.assertEqual((stats["joined"], stats["joined_rows"]), (1, 2))
        for bad in (log.split("\n", 1)[1], log.replace("adjacent=1", "adjacent=0"),
                    "GFW WAL adjacent=1\n"+log, log.replace("131072", "16384"),
                    log.replace("7 12 13", "7 12 12"),
                    log.replace("9 14 15 16 17 18", "9 12 13 14 15 16")):
            with self.assertRaises(ValueError):
                verify(bad, 5)
        # Blocks 1 and 4 share a lane but can never belong to one INSERT.
        crossed = log.replace("6 12 13 14 15 16", "6 7 8 9 10 11").replace(
            "7 12 13 14 15 16", "7 20 21 22 23 32")
        with self.assertRaisesRegex(ValueError, "граница пары"):
            verify(crossed, 5)

    def test_drain_breakdown_clips_first_receipt_and_counts_each_pair_once(self):
        breakdown = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))["drain_breakdown"]
        # The last input is at 15. Sender 0 finishes after sender 1.
        # Its first joint upload starts at 12 and ends at 20, its second
        # starts at 22 and ends at 30. The first INSERT is already in progress.
        blocks = [(1, i, i+10, i+11, end) for i, end in enumerate([20, 20, 24, 24, 30, 30])]
        stats = dict(residence=blocks, adjacent=True, phases={
            name: [2/1e6]*6 for name in ("распаковка и проверка", "INSERT", "сверка", "удаление")})
        self.assertEqual(breakdown(stats), dict(lane=0, requests=2, wait_ns=2,
                         unpack_ns=2, insert_ns=3, readback_ns=4, unlink_ns=4))
        blocks[-1] = (1, 5, 15, 16, 29)
        with self.assertRaises(ValueError):
            breakdown(stats)
        # When the earlier segment gets its ACK last, follow its sender.
        stats.update(residence=[(1, 2, 4, 5, 19), (1, 5, 8, 9, 17)], adjacent=False)
        self.assertEqual(breakdown(stats)["lane"], 0)
        self.assertEqual(breakdown(stats)["wait_ns"], 3)

    def test_release_counts_validate_both_lanes_pairs_and_tail(self):
        measure = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))["release_breakdown"]
        lines = ["GFW WAL release_v1 reuse=1"]
        # The last input occurs inside a directory fence in lane zero.
        stats = dict(blocks=5, adjacent=True, joined=2, phases={"удаление": [8/1e6]*5},
                     residence=[(1, 0, 0, 0, ack) for ack in (10, 10, 16, 16, 30)])
        stats["residence"][-1] = (1, 9, 25, 26, 30)
        for i, t in enumerate((2, 2, 8, 8, 22)):
            stamps = " ".join(str(t+d) for d in (1, 4, 5, 6, 7, 8))
            lines.append(f"GFW release {i} {stamps} 1048576 {int(i == 4)}")
        drain = dict(lane=0, unlink_ns=5)
        proof = measure(lines, stats, drain)
        self.assertEqual((proof["requests"], proof["hits"], proof["allocated"], proof["retained_bytes"]),
                         (3, 1, 4, 4*1048576))
        self.assertEqual(proof["stages"]["fence"],
                         dict(max_ns=3, total_ns=9, p95_ns=3, tail_ns=1))
        self.assertIsNone(measure([], stats, drain))
        for index, old, new in ((0, "reuse=1", "reuse=0"), (1, "1048576 0", "1048576 1"),
                                 (1, "3 6", "6 3"), (2, "3 6", "4 6"), (4, "release 3", "release 2"),
                                 (5, "1048576 1", "2097152 1"), (5, "1048576 1", "1048576 0")):
            bad = lines.copy()
            bad[index] = bad[index].replace(old, new)
            with self.assertRaises(ValueError):
                measure(bad, stats, drain)
        for bad in (lines[1:], lines[:-1], lines+lines[:1]):
            with self.assertRaises(ValueError):
                measure(bad, stats, drain)
        with self.assertRaises(ValueError):
            measure(lines, stats, dict(lane=0, unlink_ns=4))

    def test_segment_compression_cannot_be_inferred_from_table_codec(self):
        measure = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))["wal_compression"]
        one = "GFW WAL LZ4 blocks=10 stored_bytes=8000"
        two = "GFW WAL ZSTD blocks=9 stored_bytes=4500"
        self.assertEqual(measure([one], 10, 20000)["codec"], "LZ4")
        self.assertEqual(measure([two], 10, 20000)["stored_bytes"], 4500)
        for bad in ([], [one, two], [two.replace("9", "11")], [two.replace("4500", "0")],
                    [one.replace("8000", "20000")], [two.replace("ZSTD", "unknown")]):
            with self.assertRaises(ValueError):
                measure(bad, 10, 20000)

    def test_packet_schema_needs_both_physical_and_compatibility_checks(self):
        verify = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))["packet_view"]
        old, new = {"layout": 2}, {"layout": 3}
        self.assertIsNone(verify([], old, 77))
        for mode, count in (("packets", 1), ("packets-delta", 2)):
            rows = [f"GFW file db_codec\t{mode}\t15\t{count}\t1\t1", "GFW file packet_schema=15 view=28",
                    "GFW file packet_view\t77\t0"]
            self.assertEqual(verify(rows, new, 77)["codec"], mode)
            with self.assertRaises(ValueError):
                verify(rows, old, 77)
            for bad in (rows[:-1], rows[1:], rows+rows, rows+["GFW file db_codec\tids\t28\t2\t1\t1"],
                        rows[:2]+[rows[-1][:-1]+"1"],
                        [rows[0].replace("15", "28"), *rows[1:]], [rows[0], rows[1].replace("28", "27"), rows[2]]):
                with self.assertRaises(ValueError):
                    verify(bad, new, 77)
            with self.assertRaises(ValueError):
                verify(rows, new, 78)

    def test_codec_checks_live_table_and_both_devices_before_external_audit(self):
        measure = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))["storage_evidence"]
        parts = dict(active=2, active_rows=512)
        rows = ["GFW file db_codec\tids\t28\t2\t1\t1", "GFW file db_volume\t2\t512\t640\t610\t2048"]
        for stamp, counters in (("begin", "0 1 4 3 2 5"), ("drain", "0 2 8 4 5 6"),
                                ("frozen", "1 5 10 5 5 6")):
            for layer in ("disk", "wal"):
                rows.append(f"GFW file storage {layer} {stamp} {counters}")
        proof = measure(rows, parts, True)
        self.assertEqual(proof["codec"], "ids")
        for mode, count in (("packets", 1), ("packets-delta", 2)):
            header = f"GFW file db_codec\t{mode}\t15\t{count}\t1\t1"
            self.assertEqual(measure([header]+rows[1:], parts, True)["codec"], mode)
            with self.assertRaises(ValueError):
                measure([header.replace(mode, "ids")]+rows[1:], parts, True)
        self.assertEqual(proof["disk"]["drain"]["write_sectors"], 4)
        self.assertEqual(proof["wal"]["frozen"]["write_sectors"], 2)
        self.assertIsNone(measure([], parts, None))
        for mode, fields in (("stock", "0\t0\t0"), ("event", "1\t1\t0"), ("flow", "1\t0\t1")):
            variant = [f"GFW file db_codec\t{mode}\t28\t{fields}"]+rows[1:]
            self.assertEqual(measure(variant, parts, True)["codec"], mode)
        for i, old, new in ((0, "ids", "event"), (0, "28", "27"), (0, "ids", "unknown"),
                            (1, "512", "51"), (1, "610", "641"), (1, "640", "0"),
                            (2, "disk", "wal"), (4, " 8 ", " 4 "), (5, " 4 ", " 1 "),
                            (7, "frozen", "drain"), (6, " 10 ", " 7 ")):
            bad = rows.copy()
            bad[i] = bad[i].replace(old, new)
            with self.assertRaises(ValueError):
                measure(bad, parts, True)
        for bad in [rows[:-1], rows[1:], rows+rows[:1]]:
            with self.assertRaises(ValueError):
                measure(bad, parts, True)

    def test_merge_progress_excludes_drain_and_does_not_double_count_edges(self):
        measure = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))["merge_progress"]
        blocks = [(1, 10, 11, 12, 14), (3, 12, 14, 15, 20), (4, 15, 16, 16, 22), (2, 17, 20, 23, 24)]
        windows = [dict(end_ns=10, wal_rows=8, ack_rows=4)]
        history = {"intervals": [(6, 12), (14, 16), (18, 30)]}
        proof = measure(history, blocks, windows)
        self.assertEqual(proof["busy"], dict(ns=6, wal_rows=8, ack_rows=3))
        self.assertEqual(proof["idle"], dict(ns=4, wal_rows=0, ack_rows=1))
        self.assertEqual(measure({"intervals": []}, blocks, windows)["idle"],
                         dict(ns=10, wal_rows=8, ack_rows=4))
        for key in ("end_ns", "wal_rows", "ack_rows"):
            with self.assertRaises(ValueError):
                measure(history, blocks, [dict(windows[0], **{key: 1})])

    def test_part_io_reconciles_every_completion_and_excludes_deferred_work(self):
        check = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))["part_io"]
        stats = {"residence": [(4, 1000, 4000, 4500, 5000)]}
        windows = [dict(end_ns=1500, wal_rows=0, ack_rows=0), dict(end_ns=3000, wal_rows=0, ack_rows=0)]
        parts = dict(enabled=1, created=2, finished=1, active=1, active_rows=4, input_rows=4,
                     input_bytes=500, merged_bytes=410, output_rows=4, sources=2)
        def record(at, kind, *fields):
            return "GFW file db_io\t"+"\t".join(map(str, (at, kind)+fields))
        profile = "GFW file merge_io=compact-limited direct=0 bandwidth=25165824"
        algorithm = "GFW file db_algorithm\t1\t1\t0"
        layout = "GFW file db_layout\t1073741824\t0\t1\t0\t0\t4\t0"
        first = record(2, "new", 0, 2, 240, 0, 0, 0, 0, 13, 2, 6, 8, 0, 0, 0, 0, 0)
        second = record(3, "new", 0, 2, 260, 0, 0, 0, 0, 13, 2, 7, 9, 0, 0, 0, 0, 0)
        label = "GFW file db_merge\t1\t1\t4\t6\t0"
        done = record(6, "merge", 2, 4, 410, 0, 0, 490, 20, 13, 1, 150, 8, 0, 380, 0, 10, 4)
        lines = [profile, algorithm, layout, first, second, label, done]

        def result(data):
            costs = dict(insert=dict(file_syncs=26, dir_syncs=4, file_sync_us=13, dir_sync_us=17))
            return check(data, parts, {"offset_ns": 0, "intervals": [(4000, 6000)]}, stats, windows, costs)

        proof = result(lines)
        self.assertEqual(proof["merge"]["sleep_us"], 20)
        self.assertEqual(proof["new"]["file_syncs"], 26)
        self.assertEqual(proof["windows"], [1, 2])
        self.assertEqual((proof["at_ack"], proof["post_ack_ns"], proof["peak"]), (2, 1000, 2))
        self.assertEqual(proof["layout"]["compact_rows"], 4)
        self.assertIsNone(result([]))
        paced = [profile.replace("compact-limited", "paced").replace("25165824", "100663296"),
                 algorithm, layout.replace("1073741824", "67108864")]+lines[3:]
        self.assertEqual(result(paced)["bandwidth"], 96 << 20)
        high = [paced[0].replace("paced", "paced192").replace("100663296", "201326592")]+paced[1:]
        self.assertEqual(result(high)["bandwidth"], 192 << 20)
        with self.assertRaises(ValueError):
            result([paced[0].replace("100663296", "25165824")]+paced[1:])
        for index, old, new in ((0, "direct=0", "direct=1"), (0, "25165824", "0"),
                                (1, "1\t1\t0", "1\t0\t0"), (2, "1073741824", "67108864"),
                                (2, "4\t0", "2\t0"), (3, "240", "230"), (3, "13", "0"),
                                (3, "13", "12"), (3, "6\t8", "7\t8"),
                                (4, "3\tnew", "1\tnew"), (5, "\t6\t", "\t5\t"),
                                (6, "410", "409"), (6, "490", "0"), (6, "0\t490", "1\t490"),
                                (6, "2\t4\t410", "3\t4\t410"), (6, "13\t1", "13\t0")):
            bad = lines.copy()
            bad[index] = bad[index].replace(old, new)
            with self.assertRaises(ValueError):
                result(bad)
        for bad in (lines[1:], lines[:-1], lines+lines[:1], lines+[done], lines[:1]+lines[3:],
                    [profile.replace("compact-limited", "limited")]+lines[3:]):
            with self.assertRaises(ValueError):
                result(bad)

    def test_merge_alignment_coalesces_and_clips_both_sender_timelines(self):
        flow = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))
        history, cost = flow["merge_history"], flow["merge_cost"]
        stats = dict(residence=[(1, 100000000, 110000000, 200000000, 500000000)])
        parts = dict(finished=3, elapsed_ms=510)
        # Realtime = monotonic + 1 second. First two intervals overlap.
        lines = ["GFW file db_clock 1 1000000001 1",
                 "GFW file db_clock 600000000 1600000000 600000000",
                 "GFW file db_merge\t1\t1\t1090000\t1300000\t210",
                 "GFW file db_merge\t1\t1\t1200000\t1400000\t200",
                 "GFW file db_merge\t1\t1\t1450000\t1550000\t100"]
        window = history(lines, stats, parts)
        self.assertEqual((window["active_ns"], window["window_ns"]), (350000000, 400000000))
        self.assertEqual(cost(window, [(0, 100000000), (100000000, 500000000), (500000000, 560000000)]),
                         dict(total_ns=560000000, busy_ns=410000000, max_ns=400000000,
                              max_busy_ns=350000000, slow=2, slow_majority=1))
        self.assertIsNone(history([], stats, parts))
        for bad in (lines[1:], lines[:-1], lines[:1]+[lines[1].replace("1600", "1605")]+lines[2:],
                    lines[:-1]+[lines[-1].replace("1450000", "1650000")],
                    lines[:-1]+[lines[-1].replace("\t1\t1\t", "\t2\t1\t")]):
            with self.assertRaises(ValueError):
                history(bad, stats, parts)
        with self.assertRaises(ValueError):
            history(lines, stats, dict(finished=3, elapsed_ms=509))

    def test_database_scan_counters(self):
        costs = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))["database_costs"]
        write = "GFW file db_cost\tinsert\t2\t5" + "\t1"*11 + "\t0\t0\t0"
        read = "GFW file db_cost\tverify\t3\t5" + "\t1"*11
        self.assertEqual(costs([write, read+"\t4\t8\t512"], 3, 5, 1)["verify"]["read_rows"], 8)
        reply = read+"\t4\t8\t512"
        pair = reply.replace("verify\t3", "verify\t2")
        self.assertEqual(costs([write, pair], 3, 5, 1, True)["verify"]["requests"], 2)
        with self.assertRaises(ValueError):
            costs([write, reply], 3, 5, 1, True)
        with self.assertRaises(ValueError):
            costs([write, pair], 3, 5, 1)
        for suffix in ("", "\t0\t5\t512", "\t1\t4\t512", "\t1\t6\t0", "\t1\t6\t5\t4"):
            with self.assertRaises(ValueError):
                costs([write, read+suffix], 3, 5, 1)

    def test_joint_upload_requires_exact_lane_and_receipts(self):
        verify = module["wal_timeline"]
        log = ("GFW WAL joined=1 joined_rows=3\n"
               "GFW drain last=11 durable=19 confirmed=29 segments=3 limit=65536\n"
               "GFW page begin=0 end=3\n"
               "GFW segment 0 2 1 4 9 10 11 13 14 20 21 22 24 29 ram_ns=23\n"
               "GFW segment 1 2 6 8 14 14 15 15 16 17 18 19 20 21 ram_ns=18\n"
               "GFW segment 2 1 11 11 16 17 18 19 19 20 21 22 24 29 ram_ns=8\n")
        stats = verify(log, 5)
        self.assertEqual((stats["joined"],stats["joined_rows"],stats["join_limit"]), (1,3,131072))
        # Two uploads can share an ACK only when their combined row count
        # fits the measured mode. The larger variant uses a zero-width
        # input interval, so its area is exactly (durable-final)*count.
        edge = log.replace("joined_rows=3", "joined_rows=16384 limit_rows=16384").replace(
            "2 1 11 11 16", "2 16382 11 11 16").replace("ram_ns=8", "ram_ns=131056")
        self.assertEqual(verify(edge, 16386)["join_limit"], 16384)
        too_many = edge.replace("joined_rows=16384", "joined_rows=16385").replace(
            "2 16382 11", "2 16383 11").replace("ram_ns=131056", "ram_ns=131064")
        with self.assertRaisesRegex(ValueError, "размер совместной вставки"):
            verify(too_many, 16387)
        self.assertEqual(verify(too_many.replace("limit_rows=16384", "limit_rows=131072"),
                                16387)["joined_rows"],16385)
        for bad in (log.split("\n",1)[1], log.replace("joined=1", "joined=0"),
                    log.replace("joined_rows=3","joined_rows=4"), log.replace("19 20 21 22","19 20 22 22"),
                    log.replace("24 29 ram_ns=8","24 28 ram_ns=8"),
                    log.replace("19 20 21 22","19 19 21 22")):
            with self.assertRaises(ValueError):
                verify(bad,5)
        costs = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))["database_costs"]
        write = "GFW file db_cost\tinsert\t2\t5" + "\t1"*11
        read = "GFW file db_cost\tverify\t3\t5" + "\t1"*11
        self.assertEqual(costs([write,read], 3, 5, 1)["verify"]["requests"], 3)
        with self.assertRaises(ValueError):
            costs([write,read], 3, 5, 0)
        with self.assertRaises(ValueError):
            costs([write,read.replace("3","2")], 3, 5, 1)

    def test_pipeline_overlaps_next_lane_only_and_preserves_publication_order(self):
        verify = module["wal_timeline"]
        marker = "GFW replay pipeline depth=2 even_cpu_ns=11 odd_cpu_ns=9\n"
        log = (marker+"GFW WAL encoders=2 pairs=0 helper_rows=0 wait_us=0 disk_cpu_us=4 helper_cpu_us=0\n"
               "GFW drain last=11 durable=19 confirmed=24 segments=3 limit=65536\n"
               "GFW page begin=0 end=3\n"
               "GFW segment 0 2 1 4 9 10 11 13 14 15 16 17 18 19 ram_ns=23\n"
               "GFW segment 1 2 6 8 10 10 11 12 16 17 18 19 20 21 ram_ns=18\n"
               "GFW segment 2 1 11 11 14 17 18 19 19 19 20 21 22 24 ram_ns=8\n")
        self.assertEqual(verify(log, 5)["pipeline"],
                         dict(depth=2, even_cpu_ns=11, odd_cpu_ns=9, concurrent=2, concurrent_ns=6))
        for bad in (log[len(marker):], marker+log, log.replace("depth=2", "depth=3"),
                    log.replace("odd_cpu_ns=9","odd_cpu_ns=0"), log.replace("14 17 18","13 17 18"),
                    log.replace("8 10 10", "8 9 10"), "GFW replay overlap\n"+log,
                    log.replace("12 16 17","12 13 17").replace("ram_ns=18","ram_ns=12")):
            with self.assertRaises(ValueError):
                verify(bad, 5)

    def test_paired_preparation_requires_ordered_publication(self):
        verify = module["wal_timeline"]
        log = ("GFW WAL encoders=2 pairs=1 helper_rows=2 wait_us=1 disk_cpu_us=4 helper_cpu_us=3\n"
               "GFW drain last=11 durable=19 confirmed=24 segments=3 limit=65536\n"
               "GFW page begin=0 end=3\n"
               "GFW segment 0 2 1 4 9 10 11 13 14 15 16 17 18 19 ram_ns=23\n"
               "GFW segment 1 2 6 8 9 10 11 12 16 17 18 19 20 21 ram_ns=18\n"
               "GFW segment 2 1 11 11 16 17 18 19 19 19 20 21 22 24 ram_ns=8\n")
        stats = verify(log, 5)
        self.assertEqual(stats["blocks"], 3)
        mean = runpy.run_path(str(Path(__file__).with_name("flow-report.py")))["occupancy"]
        self.assertEqual(mean(stats), dict(ram=9.8e-6, waiting=.8e-6, unpack=1e-6, insert=1e-6,
                                           readback=1e-6, unlink=1.2e-6, total=14.8e-6))
        stats["phases"]["INSERT"][0] += 1
        with self.assertRaisesRegex(ValueError, "missing time"):
            mean(stats)
        for bad in (log.split("\n",1)[1], log.replace("encoders=2","encoders=1"),
                    log.replace("helper_rows=2","helper_rows=3"), log.replace("pairs=1","pairs=0"),
                    log.replace("6 8 9 10","6 8 10 10"), log.replace("11 11 16 17","11 11 15 17"),
                    log.replace("12 16 17","12 13 17").replace("ram_ns=18","ram_ns=12"),
                    log.replace("helper_cpu_us=3","helper_cpu_us=0")):
            with self.assertRaises(ValueError):
                verify(bad,5)

    def test_trace_with_independent_uploaders(self):
        verify = module["wal_timeline"]
        # The second lane confirms first. Drain must include the first lane.
        text = ("GFW drain last=11 durable=16 confirmed=24 segments=2 limit=512\n"
                "GFW segment 0 2 1 4 5 6 7 8 9 10 11 12 23 24\n"
                "GFW segment 1 3 6 11 12 13 14 15 16 17 18 19 20 21\n")
        self.assertIsNone(verify("", 5))
        stats = verify(text, 5)
        self.assertEqual(stats["older"], [0, 2])
        self.assertEqual(stats["phases"]["набор блока"], [3e-6, 5e-6])
        self.assertEqual(stats["phases"]["ожидание после набора"], [1e-6, 1e-6])
        self.assertEqual(stats["ack_ms"], 13e-6)
        disk = "GFW requested WAL ext4\nGFW WAL mount=ext4\n"
        self.assertTrue(verify(disk+text, 5)["ext4"])
        with self.assertRaises(ValueError):
            verify(disk.replace("mount=ext4", "mount=overlay")+text, 5)
        self.assertEqual(stats["wal_ms"], 5e-6)
        self.assertEqual(stats["phases"]["сверка"], [11e-6, 1e-6])
        for bad in (text+text, text.split("GFW segment 1")[0], text.replace(" 23 ", " 25 "),
                    text.replace("confirmed=24", "confirmed=21"), text.replace("last=11", "last=10"),
                    text.replace("1 3 6", "0 3 6"), text.replace("1 3 6", "1 4 6"),
                    text.replace("16 17 18", "16 15 18"), text.replace("segments=2", "segments=3")):
            with self.assertRaises(ValueError):
                verify(bad, 5)

    def test_exact_history(self):
        # Uneven arrivals, two blocks in flight, ACK order reversed.
        data = [(1, 2), (3, 5, 6), (7, 9), (10, 10, 11), (13, 14), (16, 17, 18)]
        stamps = [(7, 14), (9, 12), (14, 20), (15, 17), (18, 24), (20, 23)]
        rows, areas, lines = [], [], []
        for i, (batch, (sync, ack)) in enumerate(zip(data, stamps)):
            areas.append(sum(sync-x for x in batch))
            rows.extend((x, sync, ack) for x in batch)
            times = [sync]*5 + [(sync+ack)//2] + [ack]*4
            seq = [i, len(batch), batch[0], batch[-1], *times]
            lines.append("GFW segment "+" ".join(map(str, seq))+f" ram_ns={areas[-1]}")
        log = ("GFW drain last=18 durable=20 confirmed=24 segments=6 limit=65536\n"
               "GFW page begin=0 end=6\n"+"\n".join(lines)+"\n")
        verify, history = module["wal_timeline"], module["queue_history"]
        stats = verify(log, len(rows))
        self.assertEqual(stats["ram_ns"], areas)
        self.assertEqual(stats["taken"], [(s+a)//2 for s, a in stamps])
        for bad in ([], [x-10 for x in stats["taken"]], [x+10 for x in stats["taken"]]):
            with self.assertRaises(ValueError):
                history(dict(stats, taken=bad), 0)
        for controls, start in [(0, 1), (2, 3), (3, 7), (5, 7)]:
            parts = history(stats, controls)
            self.assertEqual(parts[0]["begin_ns"], 0)
            self.assertEqual(parts[-1]["end_ns"], 18-start)
            for w in parts:
                ticks = range(w["begin_ns"]+start, w["end_ns"]+start)
                ram = sum(x <= t < s for x, s, a in rows for t in ticks)
                disk = sum(s <= t < a for x, s, a in rows for t in ticks)
                self.assertEqual((w["ram_ns"], w["disk_ns"]), (ram, disk))
                self.assertEqual(w["wal_rows"], sum(ticks.start < s <= ticks.stop for _, s, _ in rows))
                self.assertEqual(w["ack_rows"], sum(ticks.start < a <= ticks.stop for _, _, a in rows))
                # Exclude the next block if its first stamp equals the cut.
                admitted = [r for r in rows if r[0] < ticks.stop or ticks.stop == 18]
                self.assertEqual(w["ram_end"], sum(ticks.stop < s for _, s, _ in admitted))
                self.assertEqual(w["disk_end"], sum(s <= ticks.stop < a for _, s, a in admitted))
                waiting = sum(s <= t < (s+a)//2 for t in ticks for _, s, a in rows)
                self.assertEqual(w["waiting_ns"], waiting)
                self.assertEqual(w["inflight_ns"], disk-waiting)
                self.assertEqual(w["waiting_end"], sum(s <= ticks.stop < (s+a)//2 for _, s, a in admitted))
                self.assertEqual(w["inflight_end"], sum((s+a)//2 <= ticks.stop < a for _, s, a in admitted))
        for bad in (log.replace("ram_ns=11", "ram_ns=10", 1), log.replace("ram_ns=11", "ram_ns=12", 1),
                    log.replace("ram_ns=", "ns="), log.replace("end=6", "end=7"),
                    log.replace("limit=65536", "limit=512"), log.replace("segments=6", "segments=65537"),
                    log.replace("GFW page", "GFW page begin=0 end=6\nGFW page")):
            with self.assertRaises(ValueError):
                verify(bad, len(rows))
        with self.assertRaises(ValueError):
            history(stats, len(rows)-1)
        with self.assertRaises(ValueError):
            history(dict(stats, ram_ns=[]), 0)

    def test_durable_slots(self):
        verify = module["wal_timeline"]
        # The even uploader has a backlog. The odd lane catches up
        # immediately. Fewer than 16 pending in total can still exhaust
        # the 8 slots of a single default lane.
        lines = ["GFW requested WAL ext4", "GFW WAL mount=ext4",
                 "GFW WAL volume ext4 backing=254:2 loop=7:0 direct=1",
                 "GFW WAL slots=128 touched=17",
                 "GFW drain last=17 durable=17 confirmed=18 segments=17 limit=65536",
                 "GFW page begin=0 end=17"]
        for i in range(17):
            t = i+1
            seq = [i, 1, t, t]+[t]*5+([t]*5 if i%2 else [18]*5)
            lines.append("GFW segment "+" ".join(map(str, seq))+" ram_ns=0")
        text = "\n".join(lines)
        self.assertEqual(verify(text, 17, 128)["touched"], 17)
        for bad in (text.replace("slots=128 touched=17", "slots=16 touched=16"),
                    text.replace("touched=17", "touched=0"), text.replace("touched=17", "touched=18"),
                    text.replace("volume ext4", "volume tmpfs")):
            with self.assertRaises(ValueError):
                verify(bad, 17)
        with self.assertRaises(ValueError):
            verify(text, 17, 16)

    def test_hour_pages(self):
        # One simulated hour at 200 ms per segment. Real clock/IO tests
        # are separate, this only checks paging and time integration.
        count, n, dt = 18000, 35000, 200_000_000
        end = 1+count*dt
        log = [f"GFW drain last={end} durable={end+1} confirmed={end+dt+1} segments={count} limit=65536"]
        for i in range(count):
            if i%128 == 0:
                log.append(f"GFW page begin={i} end={min(i+128, count)}")
            t = 1+i*dt
            seq = [i, n, t, t+dt]+[t+dt+1]*5+[t+dt*2+1]*5
            log.append("GFW segment "+" ".join(map(str, seq))+f" ram_ns={n*(dt//2+1)}")
        text = "\n".join(log)
        verify = module["wal_timeline"]
        stats = verify(text, n*count)
        history = module["queue_history"](stats, 0)
        self.assertEqual(len(history), 60)
        self.assertEqual(sum(w["rows"] for w in history), n*count)
        self.assertEqual(history[-1]["end_ns"], 3600*10**9)
        self.assertEqual(history[-1]["disk"], n)
        self.assertAlmostEqual(history[-1]["ram"], n*(dt//2+1)/dt)
        for bad in (text.replace("begin=512", "begin=384"), text.replace("GFW page begin=512 end=640\n", ""),
                    text.rsplit("\n", 1)[0], text+"\n"+log[-1]):
            with self.assertRaises(ValueError):
                verify(bad, n*count)

    def test_device_interval(self):
        measure = module["device_interval"]
        stats = dict(writes=4, sectors=512, write_ms=10, weighted_ms=1000)
        end = dict(writes=6, sectors=2560, write_ms=18, weighted_ms=4000)
        a = dict(monotonic_s=1, wal_device=stats)
        b = dict(monotonic_s=3, wal_device=end)
        self.assertEqual(measure(a, b), (0.5, 1.5, 4))
        self.assertEqual(measure(a, dict(b, wal_device=stats)), (0, 0, None))
        for bad in (dict(b, wal_device=None), dict(b, monotonic_s=1),
                    dict(b, wal_device=dict(end, writes=1))):
            self.assertIsNone(measure(a, bad))

    def test_queue_delta(self):
        delta = module["queue_delta"]
        a = dict(rows=44647, confirmed=11002, ram=33645, wal=0, flight=0)
        b = dict(rows=5142021, confirmed=5072401, ram=36395, wal=33225, flight=33225)
        self.assertEqual(delta(a, b), (2750, 33225))
        with self.assertRaises(ValueError):
            delta(a, dict(b, wal=66450))


class StallTests(unittest.TestCase):
    log = """GFW WAL test-stall tag=d2d3e197 hold_us=500079 tail=139070 written=29 head_before=179345 head_after=267788 ack_before=139070 ack_after=139070 wan=43933 lan=44510 bad=0 advanced=0 sync_error=0
    native_wal_linux_test.go:143: direct hold tag=d2d3e197 first=179346 last=267788 unique=88443 wan=43933 lan=44510 mismatches=0
GFW WAL async acked 886357 pending 0 lost 0 uncertain 0 errors 0 peak 0 capacity 524288 high-water 129056
"""

    def test_stalled_readback(self):
        with redirect_stdout(io.StringIO()) as out:
            module["stall_evidence"](self.log, {"d2d3e197": {}}, 886357)
        self.assertIn("179346–267788", out.getvalue())

    def test_reject_early_ack_or_incomplete_delivery(self):
        for orig, replacement in (
                ("ack_after=139070", "ack_after=139071"), ("tail=139070", "tail=130000"),
                ("advanced=0", "advanced=1"), ("sync_error=0", "sync_error=1"),
                ("500079", "499999"), ("high-water 129056", "high-water 128717"),
                ("bad=0", "bad=1"), ("wan=43933", "wan=43934"),
                ("head_after=267788", "head_after=267789"), ("pending 0", "pending 1"),
                ("first=179346", "first=179345"), ("unique=88443", "unique=88442"),
                ("mismatches=0", "mismatches=1"), ("tag=d2d3e197", "tag=d2d3e196"),
                ("acked 886357", "acked 886356"), ("direct hold", "partial hold")):
            with self.subTest(field=orig), self.assertRaises((ValueError, KeyError)):
                module["stall_evidence"](self.log.replace(orig, replacement, 1), {"d2d3e197": {}}, 886357)


class DecisionTests(unittest.TestCase):
    def test_exact_barrier(self):
        verify = module["decision_evidence"]
        boundary = "GFW L7 switch boundary=37\n"
        rows = "    audit.go:90: direct decisions v1 rows=100 rev217=37 rev218=63 mismatches=0\n"
        good = boundary + rows
        self.assertEqual(verify(good, 100), (37, 63))
        for bad in ("", rows, boundary, good + rows, good + boundary, good.replace("=0", "=1"),
                    good.replace("boundary=37", "boundary=36"), good.replace("=63", "=64"),
                    good.replace("=100", "=99"), good.replace("=37", "=0").replace("=63", "=100"),
                    good.replace("=37", "=100").replace("=63", "=0")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                verify(bad, 100)
        with self.assertRaises(ValueError):
            verify(good, 101)


class AllocationTests(unittest.TestCase):
    def test_wal_directory_and_size(self):
        verify = module["wal_allocation_evidence"]
        row = "GFW WAL allocation bytes=16000 grows=1 fence_retries=2 fence_errno=0"
        with redirect_stdout(io.StringIO()):
            verify(row, 2, 200, 4096, True)
            verify("", 2, 200, 4096, False)
        for bad in ("", row+"\n"+row, row.replace("errno=0", "errno=5"),
                    row.replace("16000", "12287"), row.replace("16000", "170000"),
                    row.replace("grows=1", "grows=3")):
            with self.assertRaises(ValueError):
                verify(bad, 2, 200, 4096, True)


class ACLTests(unittest.TestCase):
    def test_scale_requires_one_matching_native_proof(self):
        verify = module["acl_evidence"]
        text = ("GFW audit wan 210007 lan 200004\n"
                "GFW ACL verified wan=200000 lan=200000 mismatches=0\n")
        verify(text, 200000, True, True, True)
        verify("", 0, False, False, False)
        for log in ["", text+text, text.replace("210007", "210008"),
                    text.replace("mismatches=0", "mismatches=1"),
                    text.replace("lan=200000", "lan=100000")]:
            with self.assertRaises(ValueError):
                verify(log, 200000, True, True, True)
        for args in [(200000, False, True, True), (200000, True, True, False),
                     (100000, True, True, True), (0, True, True, True)]:
            with self.assertRaises(ValueError):
                verify(text, *args)


class FeedTests(unittest.TestCase):
    def test_compare_loaded_bytes(self):
        verify = module["feed_evidence"]
        sha, base, extra = [c*64 for c in "abc"]
        inventory = ''.join(json.dumps(dict(active=20, **row))+'\n' for row in
                            [dict(indexed=4), dict(indexed=3), dict(indexed=2), dict(uris=1)])
        loaded = ''.join(f'GFW {src} image {key} {str(i)*64}\n'
                         for src in ('Feed', 'loaded')
                         for i, key in enumerate(('dns', 'tls', 'host', 'uri')))
        ids = f'base={base} local={extra}'
        local = f'GFW Feed comparison {ids}\n'+inventory+loaded
        feed = f'GFW Feed zip={sha} {ids} active=12 added=8 indexed=10\n'+inventory+loaded
        ref = f"Full ET {ids} loaded=21 file_ioc=1 failed=0 skipped=0\n"
        with redirect_stdout(io.StringIO()):
            self.assertTrue(verify(feed, local, sha, ref))
            self.assertTrue(verify(local, reference=ref))
            self.assertFalse(verify("legacy"))
            self.assertTrue(verify(local))
            self.assertTrue(verify(feed, local, sha))
        for args in [(feed, local, sha, ref.replace("loaded=21", "loaded=20")),
                     (feed, local, sha, ref.replace("skipped=0", "skipped=1")),
                     (feed, local, sha, ref.replace(base, sha)), (feed, local, sha, ref+ref),
                     (feed,), (feed, feed, sha), (local, local, sha), ("", local, sha),
                     (feed, None, sha), (feed, local, None), (feed, local, "f"*64),
                     (feed, local.replace(base, sha), sha), (feed.replace(extra, sha), local, sha),
                     (feed, local.replace("1"*64, "9"*64), sha),
                     (feed.replace("loaded image dns 0", "loaded image dns 1"), local, sha),
                     (feed.replace("active=12", "active=14"), local, sha),
                     (feed.replace("indexed=10", "indexed=11"), local, sha),
                     (feed.replace('"active": 20', '"active": 19', 1), local, sha),
                     (feed, local+loaded, sha), (feed+loaded, local, sha)]:
            with self.assertRaises(ValueError):
                verify(*args)


class RateTests(unittest.TestCase):
    def test_uri_companion_and_trace(self):
        digest = "f"*64
        text = ("GFW URI indexed=2336 unsupported=47770 checked=28 skipped=0 matched=3 alerts=5 overlap=1\n"
                f"HTTP receipts pcap={digest} frames=270 flows=4 objects=4 sha256_hits=3 clean=1 host_profile=8 missing=0 unexpected=0\n"
                f"URI receipts pcap={digest} frames=270 flows=4 combined=1 separate=1 uri_only=1 host_only=1 missing=0 unexpected=0\n")
        host = dict(active=53269, http=22490, indexed=3163)
        inv = dict(active=53269, http=22490, hosts=3163, uris=2336, unsupported=47770)
        run = module["uri_evidence"]
        with redirect_stdout(io.StringIO()):
            run(text, host, inv, 28)
        raw = dict(inv, unsupported=47766, stream=4)
        mixed = (text.replace("unsupported=47770", "unsupported=47766") +
                 "GFW TCP web indexed=4 window=2560 scanned=0 bytes=0 replays=0 alerts=0 overlap=0 deferred=0\n")
        with redirect_stdout(io.StringIO()):
            run(mixed, host, raw, 28)
        state = dict(raw, unsupported=47761, bits=19, setters=26, readers=5)
        note = (mixed.replace("unsupported=47766", "unsupported=47761") +
                "GFW Flowbits bits=19 setters=26 readers=5 sets=0 alerts=0 deferred=0 incomplete=0\n")
        with redirect_stdout(io.StringIO()):
            run(note, host, state, 28)
        for key in ("bits=19", "readers=5", "setters=26", "sets=0", "incomplete=0"):
            with self.assertRaises(ValueError):
                run(note.replace(key, key+"1"), host, state, 28)
        for key in ("deferred=0", "alerts=0", "indexed=4", "window=2560"):
            with self.assertRaises(ValueError):
                run(mixed.replace(key, key+"1"), host, raw, 28)
        with self.assertRaises(ValueError):
            run(text, host, raw, 28)
        for field in inv:
            with self.assertRaises(ValueError):
                run(text, host, dict(inv, **{field: inv[field]-1}), 28)
        for key in ["indexed=2336", "checked=28", "alerts=5", "overlap=1", "combined=1",
                    "separate=1", "host_only=1", "frames=270", digest]:
            with self.assertRaises(ValueError):
                run(text.replace(key, key[:-1]+"2", 1), host, inv, 28)
        with self.assertRaises(ValueError):
            run(text+text, host, inv, 28)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(report(fixture(), uri=True), 1)

    def test_mixed_service_shadow(self):
        controls = f"""GFW L7 host shadow {'e'*64}
GFW L7 service selectors=21 unmapped=3
GFW L7 priority=categories
test=profiles status=ok sessions=40 source=ok frames=392 capture_loss=0
    reference.go:104: Linux nDPI host reference frames=392 flows=40 matched=31
    direct.go:90: host shadow receipts revision=216 frames=392 flows=40 http=15 tls=16 negative=8 deferred=1 differences=0 order=categories
"""
        check = module["host_profile_evidence"]
        with redirect_stdout(io.StringIO()):
            self.assertEqual(check(controls, "categories"), 392)
            self.assertEqual(check(controls.replace("categories", "services"), "services"), 392)
            with self.assertRaises(ValueError):
                check(controls, "services")
            for line in controls.splitlines(keepends=True):
                for replacement in ("", line + line):
                    with self.assertRaises(ValueError):
                        check(controls.replace(line, replacement), "categories")
            for old, new in (("matched=31", "matched=30"), ("frames=392", "frames=391"),
                             ("revision=216", "revision=215"), ("negative=8", "negative=9"),
                             ("unmapped=3", "unmapped=0"), ("order=categories", "order=services"),
                             ("deferred=1", "deferred=0"), ("differences=0", "differences=1"),
                             ("capture_loss=0", "capture_loss=1")):
                with self.assertRaises(ValueError):
                    check(controls.replace(old, new, 1))
            self.assertEqual(report(fixture(), l7_apps="services"), 1)
            with self.assertRaises(ValueError):
                check(controls, "categories", True)

    def test_bidirectional_cache_shadow(self):
        controls = f"""GFW L7 host shadow {'e'*64}
GFW L7 service selectors=21 unmapped=3
GFW L7 priority=services
GFW L7 cache old=217 rejected=1 new=218 sha256={'f'*64}
test=profiles status=ok sessions=40 source=ok frames=512 capture_loss=0
    Linux replay order=wal frames=512 moved=2
    Linux nDPI host reference frames=512 flows=40 matched=31
    cache receipts frames=512 syn=40 closed=40 first=31 wait=192 no_group=72 expired=4 hits_out=121 hits_in=92 payload_out=30 payload_in=31 differences=0
    host shadow receipts revision=217 frames=512 flows=40 http=15 tls=16 negative=8 deferred=1 differences=0 order=services
"""
        check = module["host_profile_evidence"]
        with redirect_stdout(io.StringIO()):
            self.assertEqual(check(controls), 512)
            self.assertEqual(check(controls, "services", True), 512)
            self.assertEqual(report(fixture(), l7_cache=True), 1)
            for line in controls.splitlines(keepends=True):
                for replacement in ("", line + line):
                    with self.assertRaises(ValueError):
                        check(controls.replace(line, replacement))
            for old, new in (("f"*64, "e"*64), ("rejected=1", "rejected=0"), ("new=218", "new=217"),
                             ("wal frames=512", "wal frames=511"), ("moved=2", "moved=513"),
                             ("receipts frames=512", "receipts frames=513"), ("closed=40", "closed=39"),
                             ("expired=4", "expired=0"), ("wait=192", "wait=191"), ("hits_in=92", "hits_in=91"),
                             ("payload_in=31", "payload_in=30"), ("payload_out=30", "payload_out=29"),
                             ("differences=0", "differences=1"), ("revision=217", "revision=216")):
                with self.assertRaises(ValueError, msg=old):
                    check(controls.replace(old, new, 1))

    def test_default_actions_shadow(self):
        controls = f"""GFW L7 host shadow {'e'*64}
GFW L7 service selectors=21 unmapped=3
GFW L7 priority=services
GFW L7 cache old=217 rejected=1 new=218 sha256={'f'*64}
test=profiles status=ok sessions=48 source=ok frames=644 capture_loss=0
    Linux replay order=wal frames=644 moved=6
    Linux nDPI host reference frames=644 flows=48 matched=32
    cache receipts frames=644 syn=48 closed=48 first=48 wait=240 no_group=0 expired=4 hits_out=199 hits_in=153 payload_out=58 payload_in=47 differences=0
    default receipts frames=644 http=3 tls=6 unknown=4 budget=3 drop=6 log=10 hits_out=74 hits_in=58 retired_drop=4 ech=2 differences=0
    host shadow receipts revision=217 frames=644 flows=48 http=15 tls=17 negative=16 deferred=0 differences=0 order=services
"""
        check = module["host_profile_evidence"]
        with redirect_stdout(io.StringIO()):
            self.assertEqual(check(controls), 644)
            self.assertEqual(report(fixture(), l7_defaults=True), 1)
            reversed_order = controls.replace("services", "categories")
            with self.assertRaises(ValueError):
                check(reversed_order)
            self.assertEqual(check(reversed_order.replace("drop=6 log=10", "drop=1 log=15"), "categories", True, True), 644)
            for line in controls.splitlines(keepends=True):
                for replacement in ("", line + line):
                    with self.assertRaises(ValueError, msg=line):
                        check(controls.replace(line, replacement))
            for old, new in (("default receipts frames=644", "default receipts frames=643"),
                             ("ech=2", "ech=1"), ("unknown=4", "unknown=5"), ("budget=3", "budget=2"),
                             ("first=48", "first=47"), ("retired_drop=4", "retired_drop=3"),
                             ("hits_out=74", "hits_out=175"), ("hits_in=58", "hits_in=10"),
                             ("log=10", "log=9"), ("negative=16", "negative=15"),
                             ("no_group=0", "no_group=1"), ("payload_in=47", "payload_in=46")):
                with self.assertRaises(ValueError, msg=old):
                    check(controls.replace(old, new, 1))

    def test_ring_and_confirmation_are_distinct(self):
        def sample(acked, pending, high):
            return (f"GFW WAL async acked {acked} pending {pending} lost 0 uncertain 0 errors 0 "
                    f"peak 0 capacity 512 high-water {high}\n")
        # Work already frozen can make pending exceed the ring high-water.
        data = sample(0, 0, 0)+sample(805, 200, 125)+sample(1905, 100, 153)+sample(2005, 0, 153)
        def run(text):
            module["mixed_wal_evidence"](text, [("first", 500), ("second", 500)], 2005,
                                         [("2", "2005", "2005", "4", "153")])
        with redirect_stdout(io.StringIO()):
            run(data)
            for before, after in (("pending 200", "pending 201"), ("acked 1905", "acked 1904"),
                                  ("capacity 512", "capacity 256"), ("high-water 125", "high-water 154"),
                                  ("acked 2005", "acked 2004"), ("lost 0", "lost 1")):
                with self.assertRaises(ValueError):
                    run(data.replace(before, after, 1))
            with self.assertRaises(ValueError):
                run(data+sample(2005, 0, 153))

    def test_domain_policy_shadow(self):
        controls = f"""GFW L7 host shadow {'e'*64}
test=profiles status=ok sessions=16 source=ok frames=192 capture_loss=0
    reference.go:104: Linux nDPI host reference frames=192 flows=16 matched=10
    direct.go:90: host shadow receipts revision=215 frames=192 flows=16 http=5 tls=5 negative=6 differences=0
"""
        check = module["host_profile_evidence"]
        with redirect_stdout(io.StringIO()):
            self.assertEqual(check(controls), 192)
            for line in controls.splitlines(keepends=True):
                for replacement in ("", line + line):
                    with self.assertRaises(ValueError):
                        check(controls.replace(line, replacement))
            for old, new in (("matched=10", "matched=9"), ("frames=192", "frames=191"),
                             ("revision=215", "revision=214"), ("negative=6", "negative=5"),
                             ("differences=0", "differences=1"), ("capture_loss=0", "capture_loss=1")):
                with self.assertRaises(ValueError):
                    check(controls.replace(old, new, 1))
            self.assertEqual(report(fixture(), l7_hosts=True), 1)

    def test_l7_replay_evidence(self):
        controls = """L7 serial=1 rule=dns-wan native=DNS/2/1/DNS wan ndpi=DNS/2/1/DNS wan match=1
L7 serial=2 rule=dns-lan native=DNS/1/1/DNS lan ndpi=DNS/1/1/DNS lan match=1
L7 serial=3 rule=dns-deny-wan native=DNS/3/1/DNS wan ndpi=DNS/3/1/DNS wan match=1
L7 serial=4 rule=dns-wan native=DNS/2/1/DNS wan ndpi=DNS/2/1/DNS wan match=1
L7 serial=5 rule=dns-deny-lan native=DNS/3/1/DNS lan ndpi=DNS/3/1/DNS lan match=1
L7 rejected=missing,extra,duplicate,order,side,rule,action,ordinal,app,reason,address,port
    verify.go:90: direct L7 receipts serials=1..5 ioc=3 dns_deny=2
    verify.go:90: direct L7 rate flows=64 matched=128
"""
        check = module["l7_evidence"]
        check(controls)
        lines = controls.splitlines(keepends=True)
        for line in lines:
            for changed in ("", line + line):
                with self.assertRaises(ValueError):
                    check(controls.replace(line, changed))
        for original, altered in (("ndpi=DNS/2", "ndpi=DNS/3"), ("match=1", "match=0"),
                                  ("DNS/3/1", "DNS/3/2"), ("128", "127"), ("ioc=3", "ioc=4"),
                                  ("duplicate,", ""), ("DNS lan", "DNS wan")):
            with self.assertRaises(ValueError):
                check(controls.replace(original, altered))
        with redirect_stdout(io.StringIO()):
            self.assertEqual(report(fixture(), l7_compare=True), 1)
            self.assertEqual(report(fixture() + controls), 1)

    def test_load_intervals(self):
        samples = [dict(monotonic_s=i, vpp=dict(cpu_pct=125+i),
                        audit=dict(rows=rows, confirmed=ack, elapsed_ms=i*1000))
                   for i, (rows, ack) in enumerate(((10, 10), (110, 10), (210, 10),
                                                     (310, 260), (410, 410)))]
        # Exclude controls and final drain, retain the whole stalled second.
        self.assertEqual(list(module["load_intervals"](samples, 10, 410)),
                         [(1, 127, 200), (1, 128, 50)])
        for i, sample in enumerate(samples):
            sample["vpp_workers"] = {f"vpp_wk_{k}": dict(tid=40+k, interval_ms=1000,
                                                        cpu_ms=i*100+k*400) for k in range(2)}
        self.assertEqual(module["worker_load"](samples, 10, 410), (2, 25, 65))
        samples[3]["vpp_workers"]["vpp_wk_0"]["tid"] = 93
        with self.assertRaises(ValueError):
            module["worker_load"](samples, 10, 410)

    def test_runtime_profile(self):
        header = "Name State Calls Vectors Suspends Packet-Clocks Vectors/Call\n"
        log = ("GFW TX owner=2 sender=1 ports=wan\nThread 1 vpp_wk_0 (lcore 2)\n" + header +
               "host-wanp-tx active 2 6 0 2.08e4 3\n"
               "gfw-tx-resume active 2 6 0 27 3\n"
               "Thread 2 vpp_wk_1 (lcore 3)\n" + header +
               "af-packet-input polling 10 10 0 323 1\n"
               "gfw-native-input active 2 6 0 300 3\n"
               "gfw-audit active 2 4 0 250 2\n"
               "host-lanp-tx active 2 4 0 210 2\n"
               "nat44-ed-in2out active 2 6 0 912 3\n"
               "nat44-ed-out2in active 2 4 0 751 2\n"
               "gfw-tx-handoff active 2 6 0 121 3\n")
        with redirect_stdout(io.StringIO()) as out:
            module["runtime_profile"](log, 6, 4)
        dispatch = ("GFW pair owner=2 helper=1 shards=2\n"
                    "GFW TX ports=wan submitted=8 resumed=8 errors=0\n"
                    "GFW dispatch ports=wan frames=2 peak=4 enqueue_ns=730 longest_ns=400\n")
        joined = dispatch + log
        self.assertEqual(module["dispatch_evidence"](joined, "wan"), "wan")
        ring = ("GFW ring-input worker=1 polling\n" +
                joined.replace("gfw-tx-resume active", "gfw-tx-ring polling 13 6 0 42 0.46\ngfw-tx-resume active") +
                "GFW buffer-ring capacity=512 published=8 consumed=8\n")
        self.assertEqual(module["dispatch_evidence"](ring, "wan", True), "wan")
        with redirect_stdout(io.StringIO()):
            module["runtime_profile"](ring, 6, 4)
        with self.assertRaises(ValueError):
            module["runtime_profile"](ring.replace("13 6 0", "13 5 0"), 6, 4)
        for old, new in (("published=8", "published=7"), ("consumed=8", "consumed=9"),
                         ("worker=1", "worker=2"), ("gfw-tx-ring polling", "gfw-tx-ring disabled"),
                         ("capacity=512", "capacity=511"), ("GFW buffer-ring", "missing")):
            with self.assertRaises(ValueError):
                module["dispatch_evidence"](ring.replace(old, new), "wan", True)
        with redirect_stdout(io.StringIO()):
            module["runtime_profile"](joined, 6, 4)
        with self.assertRaises(ValueError):
            module["dispatch_evidence"](joined, "both")
        for old, new in (("GFW dispatch", "missing"), ("ports=wan frames", "ports=both frames"),
                         ("frames=2", "frames=0"), ("peak=4", "peak=3"), ("peak=4", "peak=9"),
                         ("resumed=8", "resumed=7"), ("enqueue_ns=730", "enqueue_ns=801"),
                         ("longest_ns=400", "longest_ns=731"), ("helper=1", "helper=2")):
            with self.subTest(field=old), self.assertRaises(ValueError):
                module["runtime_profile"](joined.replace(old, new), 6, 4)
        with self.assertRaises(ValueError):
            module["dispatch_evidence"](dispatch + joined)
        self.assertIsNone(module["dispatch_evidence"](log))
        self.assertIn("CPU 2 host-wanp-tx пакетов=6 вызовов=2 пакетов/вызов=3.00 Packet-Clocks=20800",
                      out.getvalue())
        for a, b in (("2.08e4", "nan"), ("Packet-Clocks", "Clocks"), ("owner=2", "owner=3"),
                     ("lcore 2", "lcore 3"), ("2 4 0", "2 5 0"), ("nat44-ed-in2out", "missing"),
                     ("ports=wan", "ports=both"), ("2 6 0", "0 6 0")):
            with self.subTest(a=a), self.assertRaises(ValueError):
                module["runtime_profile"](log.replace(a, b), 6, 4)

        tx = "host-wanp-tx active 2 6 0 2.08e4 3\n"
        pair = re.sub(r"^GFW TX .*\n", "GFW pair owner=2 helper=1 shards=2\n", log)
        pair = re.sub(r"^gfw-tx-.*\n", "", pair, flags=re.M)
        with self.assertRaises(ValueError):
            module["runtime_profile"](pair, 6, 4)
        with redirect_stdout(io.StringIO()):
            module["runtime_profile"](pair.replace(tx, "")+tx, 6, 4)

    def test_cpu_steal(self):
        relay = runpy.run_path(str(Path(__file__).parents[1] / "ndpi" / "relay.py"))
        sample = relay["cpu_sample"]
        rows = ["cpu 1 1 1 100 0 2 1 0", "cpu0 2 1 0 87 1 2 2 5 10 2",
                "cpu1 3 2 0 160 1 2 2 30 3 2", "intr 300"]
        cpu = sample(rows)
        self.assertEqual(cpu, dict(ticks0=100, steal0=5, ticks1=200, steal1=30))
        for invalid in [rows[:1], rows + rows, ["cpu1 3 3 3 3 3 3 3"]]:
            with self.assertRaises(ValueError):
                sample(invalid)
        soft = {i: [0]*3 for i in [0, 1]}
        delta = relay["kernel_delta"]((soft, dict.fromkeys(cpu, 0)), (soft, cpu))
        stats = ("kernel 10:1 RcvbufErrors=0 SndbufErrors=0 InErrors=0 rx_dropped=0 "
                 "tx_dropped=0 rx_errors=0 tx_errors=0 " + delta)
        with redirect_stdout(io.StringIO()) as out:
            module["kernel_evidence"](stats, "10:1")
        self.assertIn("11.67%", out.getvalue())
        self.assertIn("CPU 1 15.00%", out.getvalue())
        for a, b in (("ticks0=100", "ticks0=0"), ("steal1=30", ""), ("steal1=30", "steal1=201")):
            with self.assertRaises(ValueError):
                module["kernel_evidence"](stats.replace(a, b), "10:1")

    def test_audit_interval(self):
        samples = [{"audit": dict(elapsed_ms=i*1000, rows=100*i, confirmed=80*i)}
                   for i in range(8)]
        samples += [{"audit": dict(elapsed_ms=8000, rows=700, confirmed=700)},
                    {"audit": dict(drained=True, confirmed=700)}]
        self.assertEqual(module["audit_interval"](samples), (7000, 700, 560))
        self.assertEqual(module["audit_interval"](samples, 0, 700), (5000, 500, 400))
        with self.assertRaises(ValueError):
            module["audit_interval"](samples, 0, 699)
        poll = samples[3]["audit"]
        repeat = samples[:4] + [{"audit": dict(poll, audit_age_s=1)}] + samples[4:]
        self.assertEqual(module["audit_interval"](repeat), (7000, 700, 560))
        repeat[4]["audit"]["confirmed"] += 1
        with self.assertRaises(ValueError):
            module["audit_interval"](repeat)
        samples[4]["audit"] = None
        self.assertIsNone(module["audit_interval"](samples))
        samples[6]["audit"]["confirmed"] = 0
        with self.assertRaises(ValueError):
            module["audit_interval"](samples)

    def test_external_raw_files(self):
        join = module["external_log"]
        engine = "mbps=1000 seconds=30 tag=010203ab planned=2626050"
        relay = "READY 010203ab\n" + engine + "\nkernel 1000:30 iface=eth2"
        sender = "target=1000 tag=010203ab"
        status = "sender_exit 0 relay_exit 0\n"
        self.assertIn("Trial 1000:30\n", join(engine, sender, relay, status))
        self.assertIn("sender_exit 1", join(engine, sender, relay, status.replace("exit 0", "exit 1")))
        for bad in (relay + "\nREADY 010203ab", relay.replace("30 iface", "15 iface"),
                    relay.replace("2626050", "2626051"), relay.replace("010203ab", "deadbeef")):
            with self.assertRaises(ValueError):
                join(engine, sender, bad, status)
        with self.assertRaises(ValueError):
            join(engine, sender + "\n" + status, relay, "")
        with self.assertRaises(ValueError):
            join(engine, sender.replace("ab", "ac"), relay, status)

    def test_external_sender(self):
        trial = dict(mbps=10, seconds=1, planned=875, relay_tx=875,
                     udp_gso=1, gso_batches=50, gso_segments=800)
        sender = """Trial 10:1
guard=ok queue=0
rx_window=1 from_ms=0 window_ms=1000 unique=875 window_mbps=9.996
target=10 seconds=1 tag=00000abc planned=875 sent=875 received=875 missing=0 dup=0 invalid=0 extra=0 stopped=0 live_replies=875 send_ms=1000 total_ms=1000 tx_mbps=9.996 live_mbps=9.996 rx_mbps=9.996
guard=ok queue=0
kernel 10:1 RcvbufErrors=0 SndbufErrors=0 InErrors=0 rx_dropped=0 tx_dropped=0 rx_errors=0 tx_errors=0 processed=0:100,1:880 dropped=0:0,1:0 squeeze=0:0,1:2
sender_exit 0 relay_exit 0
"""
        with redirect_stdout(io.StringIO()):
            source_evidence(sender, {"00000abc": trial})
            tuned = {"00000abc": dict(trial, relay_timeout_ms=100, relay_slow_batches=5, relay_max_us=1245)}
            queues = sender.replace("kernel 10:1 ", "source_qdisc drops=0 requeues=1 packets=885\n"
                                    "kernel 10:1 qdisc_drops=0 qdisc_requeues=2 qdisc_packets=902 ")
            source_evidence(queues, tuned)
            multi = queues.replace("missing=0", "outer_flows=4 missing=0").replace(
                "processed=", "rx0=432 rx1=448 tx0=875 tx1=2 processed=")
            stage = {"00000abc": dict(tuned["00000abc"], outer_flows=4)}
            source_evidence(multi, stage)
            debian = multi.replace("kernel 10:1 ", "source_udp sockets=4 rcvbuf_total=33554432 drops=0\n"
                                   "kernel 10:1 iface=eth2 ")
            source_evidence(debian, stage)
            for old, new in (("sockets=4", "sockets=3"), ("33554432", "33554433"),
                             ("iface=eth2", "iface=eth9"), ("drops=0\n", "drops=1674\n"),
                             ("source_udp", "absent")):
                with self.assertRaises(ValueError):
                    source_evidence(debian.replace(old, new), stage)
            for old, new in (("outer_flows=4", "outer_flows=1"), ("outer_flows=4", ""),
                             ("tx0=875 tx1=2", ""), ("rx0=432", "rx0=-1")):
                with self.assertRaises(ValueError):
                    source_evidence(multi.replace(old, new), stage)
            with self.assertRaises(ValueError):
                source_evidence(queues.replace("packets=885", "packets=885 rx_packets=875"), tuned)
            with self.assertRaises(ValueError):
                source_evidence(queues, {"00000abc": trial})
            for marker in ("source_qdisc", "qdisc_drops=0", "drops=0 requeues", "qdisc_packets=902"):
                with self.assertRaises(ValueError):
                    source_evidence(queues.replace(marker, "absent"), tuned)
            for change in (dict(relay_timeout_ms=0), dict(relay_slow_batches=0), dict(relay_max_us=999)):
                with self.assertRaises(ValueError):
                    source_evidence(queues, {"00000abc": {**tuned["00000abc"], **change}})
            for old, new in (("tag=00000abc", "tag=00000abd"), ("Trial 10:1", "Trial 10:2"),
                             ("sender_exit 0", "sender_exit 2"), ("relay_exit 0", ""),
                             ("guard=ok", "guard=stop"), ("dup=0", "dup=1"),
                             ("dropped=0:0", "dropped=0:1"), ("rx_errors=0", "rx_errors=1"),
                             ("kernel 10:1", "kernel 10:2"), ("1:880", "0:880"),
                             ("received=875", "received=874"), ("live_mbps=9.996", "live_mbps=10"),
                             ("unique=875", "unique=874"), ("rx_window=1", "rx_window=2")):
                with self.subTest(field=old), self.assertRaises(ValueError):
                    source_evidence(sender.replace(old, new), {"00000abc": trial})
            for change in (dict(udp_gso=0), dict(gso_batches=49), dict(relay_tx=874)):
                with self.assertRaises(ValueError):
                    source_evidence(sender, {"00000abc": {**trial, **change}})
            for partial in (None, sender+sender, sender.split("target=")[0]):
                with self.assertRaises(ValueError):
                    source_evidence(partial, {"00000abc": trial})
            self.assertEqual(report(fixture(tags=("00000abc",)), False, False, False, sender), 1)

    def test_partial_delivery_cannot_pass(self):
        source = """Trial 1000:1
target=1000 sent=100 received=81 tag=12345678
mbps=1000 tag=12345678 q_tx=93 q_unique=93 r_tx=93 r_unique=93 relay_tx=81
guard=stop incomplete_delivery
"""
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(report("", source=source), 1)
        self.assertIn("100 → 93 → 93 → 93 → 93 → 81 → 81", output.getvalue())

    def result(self, text, hour=False, measurements=False, reference=None):
        with redirect_stdout(io.StringIO()):
            return report(text, hour, measurements, reference=reference)

    def test_native_wal(self):
        q = 5000000000//11424
        n = q*2 + 10025
        text = fixture(tags=("00000abc",)).replace(
            f"egress={n-9691} deny=9691", f"egress={n-9693} deny=9693").replace(
            f"checked input={n} deny=9691 ips={n-9691} blocked=2 returned={n-9693}",
            f"native checked input={n} deny=9693 egress={n-9693} ips_drop=2")
        text += """GFW engine=native DNS=GFW IPS=GFW NAT=VPP
tests=8 failures=0
GFW shadow wan sid 1002001 action drop hits 1
GFW shadow wan sid 1002002 action drop hits 0
GFW shadow lan sid 1002001 action drop hits 0
GFW shadow lan sid 1002002 action drop hits 1
GFW WAL backend=VPP encoding=RowBinary upload=sendfile
GFW buffer worker 0 queued 0 sent 0 acked 0 batches 0 high-water 0
GFW buffer worker 1 queued 0 sent 0 acked 0 batches 0 high-water 0
"""
        text += (f"GFW buffer worker 2 queued 0 sent {n} acked {n} batches 40 high-water 33333\n"
                 f"    native_wal_linux_test.go:81: GFW direct rows={n} lan={q+11} denied=9693 "
                 f"durable={n} confirmed={n} blocks=40 flight=0 calls=41 send_bytes=456789123 "
                 f"inserted={n} retries=0 recovered=0 disk_errors=0 lost=0 high_water=33333\n")
        self.assertEqual(self.result(text), 0)
        self.assertEqual(self.result(text.replace("encoding=RowBinary", "encoding=Native")), 0)
        grouped = text.replace("encoding=RowBinary", "encoding=Native") + (
            "GFW requested WAL grouping\n"
            "GFW WAL grouping target=32768 extend_min=8192 extended=1 wait_us=240000\n")
        self.assertEqual(self.result(grouped), 0)
        packed = text.replace("encoding=RowBinary", "encoding=Native") + (
            "GFW requested WAL LZ4\nGFW WAL LZ4 blocks=38 stored_bytes=20000000\n")
        self.assertEqual(self.result(packed), 0)
        for key, value in (("blocks=38", "blocks=41"), ("blocks=38", "blocks=0"),
                           ("20000000", "456789123"), ("encoding=Native", "encoding=RowBinary"),
                           ("GFW requested", "absent"), ("GFW WAL LZ4 blocks", "absent")):
            self.assertEqual(self.result(packed.replace(key, value)), 1, key)
        self.assertEqual(self.result(packed+packed.splitlines()[-1]), 1)
        self.assertEqual(self.result(packed.replace("LZ4", "ZSTD")), 0)
        self.assertEqual(self.result(packed.replace("LZ4", "ZSTD", 1)), 1)
        self.assertEqual(self.result(packed+"GFW requested WAL ZSTD\n"), 1)
        for key in ("GFW requested", "extend_min=8192", "extended=1", "encoding=Native"):
            self.assertEqual(self.result(grouped.replace(key, "missing")), 1, key)
        self.assertEqual(self.result(grouped.replace("240000", "159999")), 1)
        self.assertEqual(self.result(grouped.replace("extended=1 wait_us=240000",
                                                     "extended=41 wait_us=8000000")), 1)
        self.assertEqual(self.result(text.replace("encoding=RowBinary", "encoding=unknown")), 1)
        self.assertEqual(self.result(text+"GFW WAL backend=VPP encoding=Native upload=sendfile\n"), 1)
        spread = text + "ClickHouse cores=4,5,7\nLinux ClickHouse cpuset=4-5,7\n"
        self.assertEqual(self.result(spread), 0)
        self.assertEqual(self.result(spread.replace("4-5,7", "0-7")), 1)
        self.assertEqual(self.result(spread+"Linux ClickHouse shares=128 weight=5\n"), 0)
        self.assertEqual(self.result(spread+"Linux ClickHouse shares=128 weight=100\n"), 1)
        self.assertEqual(self.result(text+"1 nat44-in2out-worker-handoff congestion drop\n"), 1)
        devices = ""
        for port, incoming, outgoing in (("wanp", q+11, q+323), ("lanp", q+10014, q+9)):
            devices += (f"Linux veth {port}\n2: {port}\n    link/ether\n"
                        f"    RX: bytes packets errors dropped missed mcast\n    80000 {incoming} 0 0 0 0\n"
                        f"    TX: bytes packets errors dropped carrier collsns\n    78000 {outgoing} 0 0 0 0\n")
        for mode, count in (("wan", q+323), ("both", n-9693)):
            handoff = text + devices + (f"GFW TX owner=2 sender=1 ports={mode}\n"
                                        f"GFW TX ports={mode} submitted={count} resumed={count} errors=0\n")
            self.assertEqual(self.result(handoff), 0)
            for old, new in (("owner=2", "owner=1"), ("resumed=", "resumed=1"),
                             ("78000 ", "78000 1"), ("0 0 0 0", "0 1 0 0"),
                             ("errors=0", "errors=1"), ("Linux veth wanp", "Linux veth lanp"),
                             (f"submitted={count} resumed={count}", "submitted=3 resumed=3")):
                self.assertEqual(self.result(handoff.replace(old, new)), 1, (old, new))
        indexed = text + '{"active":53266,"dns":14047,"indexed":13617,"unsupported":39649}\n'
        indexed += "GFW MPM literals=2 dns_shadow=13617 unsupported=39649 states=160958 ioc=4 fallbacks=0\n"*2
        indexed += f"""GFW DNS shadow hits=4 multiple=2
GFW IOC dns={q+2} candidates=2 sid=4000000101 domains=2 ip=1 files=1 objects=1 incomplete=0 invalid=0
GFW regex sid=4000000102 hits={q} states=60 classes=16
GFW regex sid=4000000103 hits=2 states=60 classes=16
GFW regex sid=4000000104 hits=0 states=60 classes=16
GFW WAL HugeTLB=137216 KiB
VPP HugeTLB resident=290816 KiB
GFW WAL mapped row_bytes=456789123 encode_us=100 sync_us=300
GFW WAL time freeze_us=500 insert_us=300 verify_us=222
"""
        self.assertEqual(self.result(indexed), 0)
        self.assertEqual(self.result(indexed.replace("GFW WAL mapped", "missing mapped")), 1)
        self.assertEqual(self.result(indexed.replace("verify_us=222", "verify_us=0")), 1)
        self.assertEqual(self.result(indexed.replace("hits=4 multiple=2", "hits=2 multiple=0")), 1)
        capture = indexed.replace("ioc=4", "ioc=5").replace("files=1 objects=1", "files=3 objects=4")
        proof = f"pcap={'a'*64} frames=16 flows=4 objects=4 sha256_hits=3 clean=1"
        capture += ("GFW HTTP evidence=http.1234abcd.pcap\n"
                    "test=web status=ok flows=4 bytes=200704 frames=16 capture_loss=0\n"
                    "GFW HTTP completed=4 chunked=2 bytes=200704 reordered=0 repeated=0 conflicts=0 pending=0\n"
                    f"    native_wal_linux_test.go:90: HTTP receipts {proof} missing=0 unexpected=0\n")
        reference = f"HTTP reference {proof}\nHTTP alert frame delta 8060=2 8061=2 8063=2\n"
        self.assertEqual(self.result(capture), 0)
        self.assertEqual(self.result(capture, reference=reference), 0)
        tls = capture.replace("frames=16", "frames=10").replace("tests=8", "tests=9").replace("specials=10", "specials=11")
        tls += ('{"active":53266,"tls":9916,"indexed":8340,"unsupported":44926}\n'
                'GFW TLS indexed=8340 unsupported=44926 names=4 matched=2 alerts=3 multiple=1 omitted=0 '
                'tcp_errors=0 incomplete=0 invalid=0 limited=0 ech=1 no_name=1 other=4\n'
                'test=tls status=ok sessions=6 nat=ok frames=6 capture_loss=0\n'
                f'TLS receipts pcap={"b"*64} frames=6 flows=6 matches=2 missing=0 unexpected=0\n')
        self.assertEqual(self.result(tls), 0)
        modern = tls.replace("sessions=6 nat=ok", "sessions=6 source=ok")
        self.assertEqual(self.result(modern.replace("clean=1 ", "clean=1 host_profile=0 ")), 0)
        self.assertEqual(self.result(modern.replace("source=ok", "source=failed")), 1)
        for version, counts in ((7, "matched=2 alerts=3 multiple=1"), (8, "matched=3 alerts=5 multiple=2")):
            host = modern.replace("clean=1 ", f"clean=1 host_profile={version} ")
            host += ('{"active":53266,"http":22487,"indexed":3163,"unsupported":50103}\n'
                     f'GFW Host version={version} indexed=3163 unsupported=50103 names=4 {counts} '
                     'omitted=0 incomplete=0 invalid=0 limited=0 no_name=0 other=0 extra=0\n')
            self.assertEqual(self.result(host), 0)
            for key in ("host_profile=", "GFW Host ", '"http":', '"indexed":3163', counts, "extra=0"):
                self.assertEqual(self.result(host.replace(key, "missing")), 1, key)
            owner, other = q+5000, q+5025
            paired = host + (
                "GFW pair owner=2 helper=1 shards=2\n"
                f"GFW pair calls=1000 claimed=700 reclaimed=300 owner={owner} helper=2800 local={other-2800} join_ns=35\n"
                f"GFW shard id=0 wan={owner-42} lan=42 udp={owner-8} tcp=8 deny=4850\n"
                f"GFW shard id=1 wan=5056 lan={q-31} udp={other-8} tcp=8 deny=4843\n"
                f"    native_wal_linux_test.go:90: paired inspection verified helper=2800 local={other-2800} owner={owner}\n")
            self.assertEqual(self.result(paired), 0)
            for before, after in (("calls=1000", "calls=999"), ("helper=2800", "helper=0"),
                                  ("claimed=700", "claimed=0"), ("deny=4850", "deny=4851"),
                                  ("tcp=8", "tcp=9"), ("id=1 wan", "id=0 wan"),
                                  ("inspection verified", "unverified"), ("owner=2 helper=1", "owner=1 helper=2")):
                self.assertEqual(self.result(paired.replace(before, after)), 1, before)
        for key in ("tls status=ok", "TLS receipts", "omitted=0", "ech=1", "alerts=3", "tcp_errors=0",
                    "specials=11", "frames=6", '"indexed":8340', "tests=9"):
            self.assertEqual(self.result(tls.replace(key, "absent")), 1, key)
        self.assertEqual(self.result(tls.replace("frames=6", "frames=7")), 1)
        self.assertEqual(self.result(capture+"GFW requested WAL grouping\n"), 1)
        for key in ("capture_loss=0", "pending=0", "HTTP receipts", "chunked=2",
                    "completed=4", "sha256_hits=3", "clean=1", "GFW HTTP evidence=", "frames=16"):
            self.assertEqual(self.result(capture.replace(key, "absent")), 1, key)
        self.assertEqual(self.result(capture + capture.splitlines()[-1]), 1)
        self.assertEqual(self.result(capture.replace("frames=16", "frames=17")), 1)
        self.assertEqual(self.result(indexed, reference=reference), 1)
        for invalid in ("", reference*2, reference.replace("aa", "ab"), reference.replace("=2 ", "=16 "),
                        reference.replace("8063=2", "8062=2"), reference.replace("=16 ", "=15 ")):
            self.assertEqual(self.result(capture, reference=invalid), 1)
        for key in ("fallbacks=0", "invalid=0", "files=1", "hits=0 states", "domains=2",
                    "HugeTLB=137216", "unsupported=39649", f"dns={q+2}", "row_bytes=456789123", "sync_us=300"):
            self.assertEqual(self.result(indexed.replace(key, "missing")), 1, key)
        for key in ("durable", "confirmed", "inserted", "blocks", "send_bytes", "calls",
                    "retries", "recovered", "disk_errors", "lost", "flight"):
            with self.subTest(key=key):
                changed = re.sub(r"\b"+key+r"=\d+", key+("=0" if key=="send_bytes" else "=1"), text)
                self.assertEqual(self.result(changed), 1)
        for a,b in (("queued 0", "queued 1"), ("hits 1", "hits 0"), ("calls=41", "calls=39"),
                    ("batches 40", "batches 41"), ("upload=sendfile", "upload=unknown")):
            self.assertEqual(self.result(text.replace(a,b)), 1)

    def test_cumulative_windows(self):
        src = fixture(tags=("00000abc",))
        rows = [f"window tag=00000abc sec={i} q_tx={i*87000} q_rx={i*85000} r_tx={i*84000} r_rx={i*80000}\n"
                for i in range(1, 6)]
        self.assertEqual(self.result(src+"".join(rows)), 0)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(report(src, require_windows=True), 1)
        self.assertEqual(self.result(src.replace("send_ms=5000", "send_ms=4999")+"".join(rows)), 1)
        for bad in [[rows[0].replace("q_tx=87000", "q_tx=87537")]+rows[1:],
                    [f"window tag=00000abc sec={i} q_tx=0 q_rx=0 r_tx=0 r_rx=0\n" for i in range(1,6)],
                    rows[:-1], rows[::-1], rows+[rows[-1]],
                    [rows[0].replace("q_rx=85000", "q_rx=87001")]+rows[1:],
                    rows[:-1]+[rows[-1].replace("r_rx=400000", "r_rx=5")],
                    [rows[0].replace("00000abc", "00000aaa")]+rows[1:]]:
            self.assertEqual(self.result(src+"".join(bad)), 1)

    def test_measurements(self):
        q = 5000000000//11424
        n = q*2 + 10025
        log = fixture()+(
            f"RTT local_dns rate=1000:5 measured={q} missed=0 p50_us=2 p95_us=3 p99_us=4 max_us=5\n"
            f"GFW IPS return wan seen {q+320} invalid 0\n"
            f"GFW IPS return lan seen {q+12} invalid 0\n")
        for i in range(7):
            entry = {k: {"cpu_pct": 50, "rss_kib": 1024} for k in ("vpp", "ips", "collector")}
            entry["credits"] = {"wan": {"rx": q+321, "blocked": 1},
                                "lan": {"rx": q+13, "blocked": 1}}
            entry.update(monotonic_s=i, audit={"confirmed": n if i == 6 else 0,
                         "drained": i == 6, "wal": 0, "stale": False})
            log += "GFW load "+json.dumps(entry)+"\n"
        self.assertEqual(self.result(log, measurements=True), 0)
        for p999, expected in ((4.5, 0), (3.99, 1), (6, 1)):
            updated = log.replace("max_us=5", f"p999_us={p999} max_us=5")
            self.assertEqual(self.result(updated, measurements=True), expected)
        for a,b in (("missed=0", "missed=1"), ("seen ", "seen 9"), ("p95_us=3", "p95_us=7"),
                    ('"blocked": 1', '"blocked": 0'),
                    ('"drained": true', '"drained": false'), ('"monotonic_s": 6', '"monotonic_s": 9'),
                    ('"stale": false', '"stale": true')):
            with self.subTest(a=a):
                self.assertEqual(self.result(log.replace(a,b), measurements=True), 1)

    def test_short(self):
        self.assertEqual(self.result(fixture()), 0)
        self.assertEqual(self.result(fixture(), True), 1)
        self.assertEqual(self.result(""), 1)
        self.assertEqual(self.result(fixture().split("checked input")[0]), 1)

    def test_identity(self):
        for tags in ((), ("00000001",), ("00ab12cf", "00000002")):
            with self.subTest(tags=tags), redirect_stdout(io.StringIO()) as output:
                self.assertEqual(report(fixture(tags=tags)), 0)
                self.assertEqual("номера пакетов сверены" in output.getvalue(), bool(tags))
                self.assertEqual("Сверка DNS суммарная" in output.getvalue(), not tags)
        self.assertEqual(self.result(fixture(3600, ("abcd0123",)), True), 2)

    def test_identity_reject_tag(self):
        log = fixture(tags=("ab000000", "00000002"))
        for value in ("ab000000", "", "0123456", "012345678", "1234567z", "AB000001",
                      "00000002 tag=11111111", "00000002 tag="):
            with self.subTest(value=value):
                self.assertEqual(self.result(log.replace("tag=00000002", "tag="+value)), 1)
        for tag in ("ab000000", "00000002"):
            self.assertEqual(self.result(log.replace(" tag="+tag, "")), 1)
        self.assertEqual(self.result(fixture()+"direct identity tags=1\n"), 1)

    def test_identity_reject_evidence(self):
        log = fixture(tags=("1234abcd", "00000001"))
        prefix, identity = log.split("direct identity ")
        self.assertEqual(self.result(prefix), 1)
        self.assertEqual(self.result(log+"direct identity "+identity), 1)
        for field in ("tags", "flows", "wan_tx", "wan_verified", "lan_tx", "lan_verified",
                      "duplicates", "missing", "unexpected"):
            with self.subTest(field=field):
                changed = identity.replace(field+"=", field+"=1")
                self.assertEqual(self.result(prefix+"direct identity "+changed), 1)
        # A valid identity summary does not replace the DNS histogram.
        self.assertEqual(self.result(log.replace("wrong_flow_counts=0", "wrong_flow_counts=1")), 1)

    def test_reject(self):
        for k in ("unsent", "q_lost", "r_dup", "r_txerr", "q_bad", "server_udp_drops",
                  "drain_timeout", "wrong_flow_counts", "unexpected_traces"):
            with self.subTest(k=k):
                self.assertEqual(self.result(fixture().replace(k+"=0", k+"=1")), 1)
        for k in ("confirmed", "wan_logged", "lan_received", "ClickHouse", "q_live_mbps", "r_avg_mbps"):
            with self.subTest(k=k):
                self.assertEqual(self.result(fixture().replace(k+"=", k+"=0 missing=")), 1)
        self.assertEqual(self.result(fixture()+"--- FAIL: TestDirectAudit\n"), 1)

    def test_hour_inconclusive(self):
        self.assertEqual(self.result(fixture(3600), True), 2)
        self.assertEqual(self.result(fixture(3600)), 2)
        self.assertEqual(self.result(fixture(3600).replace("drain_ms=0", "drain_ms=1500"), True), 1)
        self.assertEqual(self.result(fixture(3600)+"GFW shadow hs capture 0 overflow 1\n", True), 1)


if __name__ == "__main__":
    unittest.main()
