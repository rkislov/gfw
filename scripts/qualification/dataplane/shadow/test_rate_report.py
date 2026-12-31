import io
import json
import runpy
import unittest
from contextlib import redirect_stdout
from pathlib import Path


report = runpy.run_path(str(Path(__file__).with_name("rate-report.py")))["report"]


def fixture(seconds=5):
    q = 1000000000*seconds//11424
    ms, wan, lan = seconds*1000, q+10014, q+11
    n = wan + lan
    speed = f"{q*11424/(seconds*1e6):.3f}"
    counters = " ".join(
        f"{d}_tx={q} {d}_unique={q} {d}_complete_flows=64 "
        f"{d}_live_mbps={speed} {d}_avg_mbps={speed} " +
        " ".join(f"{d}_{k}=0" for k in "lost dup extra bad peer txerr rxerr".split())
        for d in "qr")
    return f"""mbps=1000 seconds={seconds} planned={q} unsent=0 send_ms={ms} total_ms={ms} drain_ms=0 drain_timeout=0 client_pending=0 server_pending=0 flows=64 nat_flows=64 nat_errors=0 client_udp_drops=0 server_udp_drops=0 live_queries={q} live_replies={q} tail_queries=0 tail_replies=0 {counters}
GFW WAL async acked {n} pending 0 lost 0 uncertain 0 errors 0 peak 1
Collector drained elapsed_ms={ms} confirmed={n} peak_ram_rows=5
    direct_linux_test.go:131: direct committed VPP={n} ClickHouse={n} lan={lan} wan={wan} unique serials verified
    direct_linux_test.go:131: direct DNS flows=64 wan_tx={q} wan_logged={q} wan_received={q} lan_tx={q} lan_logged={q} lan_received={q} wrong_flow_counts=0 missing_controls=0 unexpected_traces=0 partial_id_sets=[false false]
    direct_linux_test.go:131: direct reconciled {n} unique VPP IDs, lan={lan} wan={wan} egress={n-9691} deny=9691, ACL=10000 specials=10
checked input={n} deny=9691 ips={n-9691} blocked=2 returned={n-9693}
"""


class RateTests(unittest.TestCase):
    def result(self, text, hour=False, measurements=False):
        with redirect_stdout(io.StringIO()):
            return report(text, hour, measurements)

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
