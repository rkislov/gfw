import io
from pathlib import Path
import runpy
import struct
import unittest


tls = runpy.run_path(str(Path(__file__).with_name("tls-reference.py")))
dns = tls["dns"]


class TLSReplay(unittest.TestCase):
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
