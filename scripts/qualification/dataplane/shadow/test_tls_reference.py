import io
from pathlib import Path
import runpy
import struct
import unittest


tls = runpy.run_path(str(Path(__file__).with_name("tls-reference.py")))
dns = tls["dns"]


class TLSReplay(unittest.TestCase):
    def test_http_profiles(self):
        captures = []
        for version in ("7", "8"):
            magic = b"GFH"+version.encode()
            image = struct.pack("!4sII4sIIBBH", magic, 1, 0, dns["HOME"], 24 << 24,
                                42, 8, 26, 0)+b".example"
            for other in (b"GFT1", b"GFH8" if version == "7" else b"GFH7"):
                with self.assertRaises(ValueError):
                    dns["inventory"](image, other)
            rows, _ = dns["inventory"](image, magic)
            out = io.BytesIO()
            corpus = tls["fixtures"](rows, out, version)
            checks, flows = corpus
            captures.append(out.getvalue())
            self.assertEqual((flows, len(checks)), (8, 51))
            self.assertIn(b"hOsT: EXAMPLE:8080\r\n", captures[-1])
            frames = [7, 25, 31, 43]
            if version == "8":
                frames.append(49)
            events = [dict(event_type="alert", pcap_cnt=i,
                           alert=dict(signature_id=42, action="allowed")) for i in frames]
            events.append(dict(event_type="stats", stats={"decoder": {"pkts": 51}}))
            native = b"".join((str(i)+(" 42" if i in frames else "")+"\n").encode() for i in range(1, 52))
            self.assertEqual(tls["verify"](rows, corpus, native, events)["alerts"], len(frames))
            with self.assertRaises(ValueError):
                tls["verify"](rows, corpus, native.replace(b"25 42\n", b"25\n"), events)
        self.assertEqual(*captures)

    def test_external_only(self):
        image = struct.pack("!4sII4sIIBBH", b"GFT1", 1, 0, dns["HOME"], 24 << 24,
                            42, 8, 27, 0)+b".example"
        with self.assertRaises(ValueError):
            dns["inventory"](image)
        rows, _ = dns["inventory"](image, b"GFT1")
        out = io.BytesIO()
        corpus = tls["fixtures"](rows, out)
        checks, flows = corpus
        self.assertEqual((flows, len(checks)), (7, 45))
        self.assertEqual(out.getvalue()[:24], dns["PCAP"])
        # Completion on split and unsplit messages with case and subdomain
        # variants. Repeated partial data must not own an alert.
        events = [dict(event_type="alert", pcap_cnt=i,
                       alert=dict(signature_id=42, action="allowed")) for i in (7, 25, 31, 43)]
        events.append(dict(event_type="stats", stats={"decoder": {"pkts": 45}}))

        def verify(eve):
            frames = {e["pcap_cnt"] for e in eve if "alert" in e}
            native = b"".join((str(i)+(" 42" if i in frames else "")+"\n").encode() for i in range(1, 46))
            return tls["verify"](rows, corpus, native, eve)

        self.assertEqual(verify(events)["alerts"], 4)
        for i in (5, 13, 19, 44):  # retransmission, wrong source, local destination, ACK
            with self.assertRaises(ValueError):
                verify(events+[dict(events[0], pcap_cnt=i)])
        with self.assertRaises(ValueError):
            verify(events[1:])


if __name__ == "__main__":
    unittest.main()
