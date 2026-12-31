"""Run locally with python3 -B scripts/qualification/dataplane/shadow/test_trace.py."""
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
identify = runpy.run_path(str(HERE / "trace.py"))["identify"]
pcap = runpy.run_path(str(HERE / "shadow-pcap.py"))

# Exercise the private VPP decoder and actual ClickHouse RowBinary encoder via
# a temporary Go overlay. Nothing is installed in internal/traffic.
GO = r"""package traffic

import (
    "encoding/binary"
    "encoding/json"
    "os"
    "testing"
)

func TestShadowTraceFixture(t *testing.T) {
    var packets [][]byte
    data, err := os.ReadFile(os.Getenv("SHADOW_IN"))
    if err != nil { t.Fatal(err) }
    if err := json.Unmarshal(data, &packets); err != nil { t.Fatal(err) }
    var rows []map[string]any
    c := &Collector{run: "fixture"}
    for i, ip := range packets {
        version := byte(3 + i%4)
        width := 128
        if version >= 5 { width = 256 }
        raw := make([]byte, width)
        raw[0], raw[1], raw[2], raw[3], raw[6] = version, byte(i%2), 4, ip[9], 1
        copy(raw[4:], ip[2:4])
        copy(raw[8:], ip[12:16])
        copy(raw[24:], ip[16:20])
        l4 := ip[4*int(ip[0]&15):]
        copy(raw[40:], l4[:4])
        copy(raw[48:], "allow")
        tag := raw[112:128]
        tag[0], tag[1] = 4, ip[9]
        copy(tag[2:], ip[2:6])
        if ip[9] == 6 {
            tag[7] = l4[13]
            copy(tag[8:], l4[4:12])
        } else if len(l4) >= 20 && (binary.BigEndian.Uint16(l4)==53 || binary.BigEndian.Uint16(l4[2:])==53) {
            copy(tag[8:], l4[8:10])
            tag[10] = l4[10] & 128
        }
        if version == 4 || version == 6 { binary.BigEndian.PutUint32(tag, TicketBase + 1) }
        if version >= 5 {
            raw[128], raw[129] = 2, 1
            if ip[9] == 6 { copy(raw[132:], "TCP") } else { copy(raw[132:], "UDP") }
            copy(raw[196:], "test")
        }
        events, err := decodeVPP(raw, 1)
        if err != nil { t.Fatal(err) }
        c.prepareVPP(events)
        if events[0].Trace != HeaderTrace(ip) { t.Fatal("wrong VPP tag") }
        e, tail, err := readRow(appendRow(nil, &events[0]))
        if err != nil || len(tail) != 0 { t.Fatal("RowBinary", err) }
        rows = append(rows, map[string]any{
            "event_id":e.EventID, "flow_id":e.FlowID, "size":*e.Bytes, "proto":e.Protocol,
            "src":e.Source, "dst":e.Destination, "sport":e.SourcePort, "dport":e.DestinationPort,
            "direction":e.Direction, "rule":e.Rule, "action":e.Action,
        })
    }
    out, err := json.Marshal(rows)
    if err != nil { t.Fatal(err) }
    if err := os.WriteFile(os.Getenv("SHADOW_OUT"), out, 0600); err != nil { t.Fatal(err) }
}
"""


def go_rows(base, packets):
    import base64

    root = HERE.parents[3]
    test = base / "fixture_test.go"
    test.write_text(GO)
    overlay = base / "overlay.json"
    target = root / "internal/traffic/shadow_trace_overlay_test.go"
    overlay.write_text(json.dumps({"Replace": {str(target): str(test)}}))
    source, output = base / "packets.json", base / "rows.json"
    source.write_text(json.dumps([base64.b64encode(ip).decode() for ip in packets]))
    subprocess.run(["go", "test", "-buildvcs=false", "-mod=readonly", "-count=1",
                    "-overlay", str(overlay), "-run", "^TestShadowTraceFixture$", "./internal/traffic"],
                   cwd=root, env=dict(os.environ, SHADOW_IN=str(source), SHADOW_OUT=str(output),
                                      GOPROXY="off"), timeout=180, check=True)
    return json.loads(output.read_text())


class TraceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cases = pcap["CASES"] + (
            (False, 8010, 9002, b"same", ()),
            (False, 8010, 9002, b"same", ()),
            (False, 8010, 53, b"\x41\x42\x01" + bytes(9), ()),
            (True, 53, 8010, b"\x41\x42\x81" + bytes(9), ()),
            (True, 53, 8010, b"\x41\x42\x81" + bytes(8), ()),
        )
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            cls.packets = pcap["capture"](base / "test.pcap", cases)
            # Exercise IHL and the maximum ID without affecting the UDP checksum.
            ip = cls.packets[-1]
            header = ip[:2] + struct.pack("!HH", len(ip) + 4, 65535) + ip[6:10] + bytes(2) + ip[12:20] + bytes(4)
            header = b"\x46" + header[1:]
            cls.packets[-1] = header[:10] + struct.pack("!H", pcap["checksum"](header)) + header[12:] + ip[20:]
            tcp = runpy.run_path(str(HERE / "tcp-pcap.py"))
            cls.segments = [f[14:14+int.from_bytes(f[16:18], "big")] for _, f, _ in tcp["cases"]()]
            rows = go_rows(base, cls.packets + cls.segments)
            cls.rows, cls.tcp_rows = rows[:len(cls.packets)], rows[len(cls.packets):]

    def test_join(self):
        rows = self.rows[::-1]
        ids = [int.from_bytes(ip[4:6], "big") for ip in self.packets[::-1]]
        got = identify(rows, self.packets[::2] + self.packets[1::2])
        self.assertEqual(got, [dict(r, id=i) for r, i in zip(rows, ids)])
        self.assertTrue(all("id" not in row for row in rows))

    def test_bad_rows(self):
        first, second = self.rows[:2]
        for replacement in ({"event_id": second["event_id"]}, {"flow_id": second["flow_id"]},
                            {"event_id": ""}, {"flow_id": "truncated"}, {"flow_id": "||||||" + "0"*32},
                            {"src": second["src"]}, {"dport": 111}, {"size": 1}, {"id": 0}):
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                identify([dict(first, **replacement)] + self.rows[1:], self.packets)
        with self.assertRaises(ValueError):
            identify(self.rows[1:], self.packets)
        with self.assertRaises(ValueError):
            identify(self.rows + [first], self.packets)

    def test_tcp(self):
        mapped = identify(self.tcp_rows[::-1], self.segments)
        self.assertEqual([r["id"] for r in mapped], list(range(len(self.segments), 0, -1)))
        # Retransmission: same flow, flags and SEQ/ACK, distinct IPv4 IDs.
        self.assertEqual(self.segments[3][20:], self.segments[4][20:])
        self.assertNotEqual(self.tcp_rows[3]["flow_id"].split("|")[6],
                            self.tcp_rows[4]["flow_id"].split("|")[6])
        ip, row = self.segments[0], self.tcp_rows[0]
        for offset in (24, 28, 33):
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                identify([row], [ip[:offset]+bytes([ip[offset] ^ 1])+ip[offset+1:]])
        for offset in (0x40, 0x60):
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "TCP header"):
                identify([row], [ip[:32]+bytes([offset])+ip[33:]])
        with self.assertRaisesRegex(ValueError, "TCP header"):
            identify([row], [ip[:2]+struct.pack("!H", 34)+ip[4:34]])
        with self.assertRaisesRegex(ValueError, "protocol mismatch"):
            identify([dict(row, proto=17)], [ip])

    def test_bad_packets(self):
        ip = self.packets[0]
        for bad in (ip[:-1], ip[:6] + b"\x20" + ip[7:], self.packets[1],
                    ip[:24] + bytes(2) + ip[26:], ip[:9] + b"\x06" + ip[10:]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                identify(self.rows, [bad] + self.packets[1:])
        with patch("hashlib.sha256") as digest:
            digest.return_value.hexdigest.return_value = "0"*64
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                identify(self.rows, self.packets)


if __name__ == "__main__":
    unittest.main()
