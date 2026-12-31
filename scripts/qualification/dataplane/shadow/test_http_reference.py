import runpy
import struct
import unittest
from pathlib import Path


ref = runpy.run_path(str(Path(__file__).with_name("http-reference.py")))
frames = ref["terminal_frames"]
compare = ref["compare"]
ports = range(8060, 8064)


def frame(port, seq, body=b"", flags=16):
    p = bytearray(54)
    p[12:15] = bytes.fromhex("080045")
    p[16:18] = (40+len(body)).to_bytes(2, "big")
    p[23] = 6
    p[26:34] = bytes.fromhex("c6336402c0000202")
    struct.pack_into("!HHI", p, 34, 8080, port, seq & 0xffffffff)
    p[46:48] = bytes([80, flags])
    p += body
    return struct.pack("<IIII", 0, 0, len(p), len(p)) + p


class ReferenceTests(unittest.TestCase):
    def test_terminal_frame_with_gap_and_duplicate(self):
        data = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        for port in ports:
            data += frame(port, -2, flags=18)
            data += frame(port, 0, b"bc") + frame(port, -1, b"a") + frame(port, 0, b"bc")
        self.assertEqual(frames(data), (16, dict(zip(ports, (3, 7, 11, 15)))))
        for invalid in (data[:-1], data + b"x", data + frame(8061, 0, b"xx"),
                        data + frame(8062, 4, b"d"), data + frame(8081, 0, b"test")):
            with self.assertRaises(ValueError):
                frames(invalid)

    def test_offline_file_parity_is_not_timing_parity(self):
        ends = {port: 10*i for i, port in enumerate(ports, 1)}
        events = []
        for port in ports:
            event = dict(src_ip="198.51.100.2", dest_ip="192.0.2.2", src_port=8080, dest_port=port)
            size, digest = ref["fixture"](port)
            events.append(dict(event, event_type="fileinfo",
                               fileinfo=dict(size=size, sha256=digest, state="CLOSED")))
            if port != 8062:
                events.append(dict(event, event_type="alert", pcap_cnt=ends[port]+2,
                                   alert=dict(signature_id=ref["SID"])))
        self.assertEqual(compare(events, ends), {8060: 2, 8061: 2, 8063: 2})
        for bad in (events[:-1], events[1:], events + [events[1]],
                    events + [dict(events[1], dest_port=8062)],
                    [dict(events[0], fileinfo=dict(events[0]["fileinfo"], gaps=True))] + events[1:]):
            with self.assertRaises(ValueError):
                compare(bad, ends)
