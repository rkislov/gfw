import runpy
import struct
import unittest
from pathlib import Path
import io


ref = runpy.run_path(str(Path(__file__).with_name("http-reference.py")))
frames = ref["terminal_frames"]
compare = ref["compare"]
ports = range(8060, 8064)
uri = runpy.run_path(str(Path(__file__).with_name("uri-reference.py")))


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
    def test_uri_reference_requires_each_positive_and_matching_host_order(self):
        image = struct.pack("!4sII4sI", b"GFU8", 2, 1, bytes((192,0,2,0)), 24 << 24)
        image += struct.pack("!BIBBBH", 1, 21, 1, 4, 1, 0) + b"test"
        image += struct.pack("!BI", 0, 19)
        rows, _ = uri["inventory"](image, b"GFU8")
        for bad in (image+b"!", image[:20], image[:-1], image[:-1]+bytes([21])):
            with self.assertRaises((ValueError, struct.error)):
                uri["inventory"](bad, b"GFU8")
        with self.assertRaises(ValueError):
            uri["fixtures"](rows, io.BytesIO(), {20: (b"example", 0, 0)})
        corpus = uri["fixtures"](rows, io.BytesIO(), {19: (b"example", 0, 0)})
        checks, flows = corpus
        self.assertEqual(flows, 20)
        native = b"".join((str(i)+(f" {sid}" if hit else "")+"\n").encode()
                          for i,(sid,_,hit) in enumerate(checks,1))
        events = [dict(event_type="alert", pcap_cnt=i, alert=dict(signature_id=sid, action="allowed"))
                  for i,(sid,_,hit) in enumerate(checks,1) if hit]
        events.append(dict(event_type="stats", stats={"decoder": {"pkts": len(checks)}}))
        result = uri["verify"](rows, corpus, native, events)
        self.assertEqual((result["host_positive"], result["uri_positive"]), (1,1))
        with self.assertRaises(ValueError):
            uri["verify"](rows, corpus, native, events[1:])
        with self.assertRaises(ValueError):
            uri["verify"](rows, corpus, native, [dict(events[0],pcap_cnt=1)]+events[1:])

    def test_method_and_anchor_controls(self):
        def index(flags, word=b"/test", magic=b"GFU9"):
            header = struct.pack("!4sII4sI", magic, 1, 0, bytes((192,0,2,0)), 24 << 24)
            record = struct.pack("!BIBBBH", flags, 22, 1, len(word), 1, 0)+word
            return uri["inventory"](header+record, magic)[0]

        for flags, word in ((64|2, b"x"), (12, b"x"), (16|3, b"test")):
            with self.assertRaises(ValueError):
                index(flags, word)
        with self.assertRaises(ValueError):
            index(2|4, magic=b"GFU8")
        stream = io.BytesIO()
        checks, flows = uri["fixtures"](index(3|12|16|32), stream)
        self.assertEqual(flows, 15)
        self.assertIn(b"GET /test HTTP/1.1", stream.getvalue())
        self.assertIn(b"POST /test HTTP/1.1", stream.getvalue())
        self.assertTrue(any(sid == -22 for sid, _, _ in checks))

    def test_uri_suffix_validation(self):
        def read(sid=23, final=1, accept=0, flags=128, scope=2, magic=b"GFUB", within=0):
            image = struct.pack("!4sII4sI", magic, 1, 0, bytes((192,0,2,0)), 24 << 24)
            image += struct.pack("!BIBBBH", scope, 23, flags | 1, 1, 0, 0)+b"/"
            if flags & 128:
                dfa = struct.pack("!4sIIII", b"GFR1", 1, 2, 1, sid)+bytes(256)
                dfa += struct.pack("!QQHQQH", 0, 0, 1, accept, final, 1)
                image += struct.pack("!HBBI", within, 0, 0, len(dfa))+dfa
            return uri["inventory"](image, magic)[0]

        rows = read()
        self.assertEqual(uri["suffix_example"](rows[23][1].condition[-1]), b"/")
        self.assertNotEqual(rows, read(flags=0))
        self.assertEqual(read(flags=64)[23][0], 2 | (8 << 16))
        for params in (dict(sid=22), dict(final=0), dict(accept=1), dict(within=5),
                       dict(magic=b"GFUA"), dict(flags=64, magic=b"GFUA"),
                       dict(flags=64, scope=1), dict(flags=192, scope=3)):
            with self.assertRaises(ValueError):
                read(**params)

    def test_pre_header_stream_is_still_checked(self):
        def compare_raw(line, hit):
            events = [{"event_type": "stats", "stats": {"decoder": {"pkts": 1}}}]
            if hit:
                events.append({"event_type": "alert", "pcap_cnt": 1,
                               "alert": {"signature_id": hit, "action": "allowed"}})
            return uri["dns"]["compare"]({11: (), 12: ()}, [(12, True, False)], line, events,
                                          early_stream_sids={11})

        self.assertEqual(compare_raw(b"1 11", 11)["alerts"], 1)
        for line, sid in ((b"1", 11), (b"1 12", 12), (b"1 11", 0), (b"1 11 11", 11)):
            with self.assertRaises(ValueError):
                compare_raw(line, sid)

    def test_request_line_and_size_extensions(self):
        def read(flags, details, magic=b"GFUA"):
            image = struct.pack("!4sII4sI", magic, 1, 0, bytes((192,0,2,0)), 24 << 24)
            image += struct.pack("!BIBBBH", flags, 22, 1, 4, 1, 0)+b"demo"+details
            return uri["inventory"](image, magic)[0]

        for flags, tail in [(129, b""), (129, b"\0"), (129, b"\x08"), (129, b"\x03"),
                            (130, b"\x04"), (133, b"\x01"), (129, b"\x02\x00\x00"),
                            (129, b"\x02\x20\x00"), (129, b"\x02\x01")]:
            with self.assertRaises((ValueError, struct.error)):
                read(flags, tail)
        with self.assertRaises(ValueError):
            read(129, b"\x01", b"GFU9")
        stream = io.BytesIO()
        checks, _ = uri["fixtures"](read(129, b"\x05"), stream)
        self.assertIn(b"demo/../unit", stream.getvalue())
        self.assertIn((22, False, True), checks)
        stream = io.BytesIO()
        checks, _ = uri["fixtures"](read(129, b"\x02\x08\x10"), stream)
        self.assertIn((-22, False, False), checks)
        stream.seek(24)
        while header := stream.read(16):
            size = struct.unpack("<4I", header)[2]
            self.assertLessEqual(size, 1514)
            self.assertEqual(len(stream.read(size)), size)

    def test_header_mask_and_negative_segment(self):
        image = struct.pack("!4sII4sI", b"GFU9", 1, 0, bytes((192,0,2,0)), 24 << 24)
        image += struct.pack("!BIBBBH", 2|64, 21, 1, 4, 1, 0)+b"test"
        for bad in (image, image+b"\0", image+b"\x40"):
            with self.assertRaises((ValueError, struct.error)):
                uri["inventory"](bad, b"GFU9")
        rows, _ = uri["inventory"](image+b"\x05", b"GFU9")
        data = io.BytesIO()
        checks, flows = uri["fixtures"](rows, data)
        self.assertEqual(flows, 14)
        self.assertEqual(sum(hit for _, _, hit in checks), 7)
        self.assertIn(b"rEfErEr: control", data.getvalue())
        self.assertIn(b"AcCeptAny: control", data.getvalue())
        self.assertEqual(checks[-3], (-21, False, False))

    def test_host_choices_and_header_bounds(self):
        header = struct.pack("!4sII4sI", b"GFH8", 1, 0, bytes((192,0,2,0)), 24 << 24)

        def parse(flags, extra):
            image = header+struct.pack("!IBBH", 51, 4, flags, 0)+b"demo"+extra
            return uri["dns"]["inventory"](image, b"GFH8")[0]

        exact = b"\x01\x04\x08\x04demo"
        self.assertEqual(parse(32, exact)[51][3], ((b"demo", 8, 4),))
        with self.assertRaises(ValueError):
            parse(32, exact.replace(b"\x08\x04", b"\x08\x05"))
        choices = b"\x03\x02\x03.on\x04.off"
        rows = parse(64, choices)
        self.assertEqual(rows[51][4], (3, (b".on", b".off")))
        names, negatives = uri["tls"]["extended_hosts"](rows[51])
        self.assertEqual(names, [b"demo.on", b"demo.off"])
        self.assertIn(b"demo.on.invalid", negatives)
        for i in range(len(choices)):
            with self.assertRaises((ValueError, struct.error)):
                parse(64, choices[:i])
        for flags, extra in ((128, b"\x00"), (128, b"\x80"), (128|64, b"\1"+choices),
                             (64, b"\x04"+choices[1:]), (64, choices.replace(b"on", b"ON"))):
            with self.assertRaises(ValueError):
                parse(flags, extra)

    def test_space_pair_boundaries(self):
        header = struct.pack("!4sII4sI", b"GFU8", 1, 0, bytes((192,0,2,0)), 24 << 24)
        def term(word, fold=1, dist=0):
            return struct.pack("!BBH", len(word), fold, dist)+word

        left, right = term(b"left"), term(b"right", dist=65535)

        def parse(*parts):
            image = header+struct.pack("!BIB", 1, 22, len(parts))+b"".join(parts)
            return uri["inventory"](image, b"GFU8")[0]

        for invalid in [(left, right), (left, left, right, left), (left, term(b"x", 0), right),
                        (left, term(b"x", dist=2), right), (left, left, term(b"x", dist=65534))]:
            with self.assertRaises(ValueError):
                parse(*invalid)
        stream = io.BytesIO()
        _, flows = uri["fixtures"](parse(term(b"test"), left, right), stream)
        self.assertEqual(flows, 15)
        for value in (b"left%20right", b"LEFT%20%20RIGHT", b"left%20~%20right", b"leftright"):
            self.assertIn(value, stream.getvalue())

    def test_wrong_uri_packet_is_not_a_match(self):
        engine = ref["compare_web"]
        event = dict(event_type="alert", src_port=8061, dest_port=8080, src_ip="192.0.2.2",
                     dest_ip="198.51.100.2", pcap_cnt=12, alert=dict(signature_id=4000000131, action="allowed"))
        stats = dict(event_type="stats", stats=dict(decoder=dict(pkts=35)))
        want = {(8061, 4000000131): 12}
        engine([event, stats], want, 35)
        for events in ([event], [stats], [dict(event, pcap_cnt=13), stats],
                       [dict(event, src_port=8060), stats], [event, event, stats]):
            with self.assertRaises(ValueError):
                engine(events, want, 35)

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
