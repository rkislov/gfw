"""Generate and independently verify the isolated VPP decision/WAL corpus."""
import hashlib
import json
import os
import re
from pathlib import Path
import runpy
import socket
import struct
import subprocess
import sys

ref = runpy.run_path(str(Path(__file__).with_name("uri-reference.py")))
tcp = ref["tcp"]
DENIES = 2048
REPORT = json.loads(Path("complete.log").read_text().splitlines()[-1])
RUN = "00000000000000000000000000000238-v-"


def prepare():
    hosts, _ = ref["dns"]["inventory"](Path("new-http").read_bytes(), b"GFH8")
    rows, _ = ref["inventory"](Path("flow").read_bytes(), b"GFUD")
    with open("test.pcap", "wb") as stream:
        checks, flows = ref["fixtures"](rows, stream, hosts)
    with open("test.pcap", "rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    assert digest == REPORT["pcap"] and flows == REPORT["flows"] and len(checks) == REPORT["packets"]
    with open("test.pcap", "rb") as stream, open("reference.txt", "wb") as out:
        subprocess.run(["./replay", "new-http", "flow"], stdin=stream, stdout=out, check=True)
    # Exercise every deny in both directions. No traffic leaves this file.
    with open("test.pcap", "ab") as stream:
        for i in range(DENIES):
            for side in range(2):
                packet = tcp["frame"](i, side, 15000, 2000+i, i, 0, 2, b"")
                stream.write(struct.pack("<4I", 1700000900, 2*i+side, len(packet), len(packet))+packet)
    for name in ("wan", "lan"):
        acl = bytearray(b"GFW1"+struct.pack("!I", DENIES+2))
        tests = [(6, 0, 2000+i, f"{name}{i}") for i in range(DENIES)]
        tests += [(17, 1, 53, "dns"), (6, 1, 0, name+"web")]
        for proto, allow, port, rule in tests:
            acl.extend(struct.pack("!6BH32x64s", 4, proto, 0, 0, allow, 0, port, rule.encode()))
        Path("smoke/policy-"+name).write_bytes(acl)
    Path("smoke/policy-l7").write_bytes(b"GFWL7001\x00\x02"+b"".join(
        bytes((side, 3, 1))+b"\x03dns\x01\x03DNS\x00\x01\x03DNS\x00\x00" for side in (0, 1)))
    print("Capture", digest, "extra_denies", DENIES*2)


def verify(passes=1):
    assert 1 <= passes <= 32
    count = REPORT["packets"]
    rows, _ = ref["inventory"](Path("flow").read_bytes(), b"GFUD")
    alerts = lan = drops = 0
    rules = set()
    with open("test.pcap", "rb") as frames, open("reference.txt", "rb") as expected:
        per_pass = count+2*DENIES
        first = sys.stdin.readline()
        limit = passes*per_pass
        prefix = re.fullmatch(r"GFW rejected prefix=(\d+) lan=(\d+) drops=(\d+) bits=(\d+) passes=(\d+)\n", first)
        if prefix:
            limit, admitted_lan, admitted_drops, admitted_bits, planned = map(int, prefix.groups())
            assert planned == passes and 0 < limit < passes*per_pass
        bits = 0
        for seq in range(1, limit+1):
            local = (seq-1) % per_pass+1
            if local == 1:
                frames.seek(0)
                expected.seek(0)
                header = frames.read(24)
                assert header == ref["dns"]["PCAP"]
                digest = hashlib.sha256(header)
            record = frames.read(16)
            size = struct.unpack("<4I", record)[2]
            assert 54 <= size <= 1514
            packet = frames.read(size)
            assert len(packet) == size
            bits += (size+24)*8
            if local <= count:
                digest.update(record)
                digest.update(packet)
            if local == per_pass:
                assert digest.hexdigest() == REPORT["pcap"]
                assert not frames.read(1) and not expected.read(1)
            ip = packet[14:]
            side = "lan" if packet[:6] == tcp["LAN_MAC"] else "wan"
            lan += side == "lan"
            deny = local > count
            action = "drop" if deny else "egress"
            rule = side+(str((local-count-1)//2) if deny else "web")
            src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
            sport, dport = struct.unpack_from("!HH", ip, 20)
            length = int.from_bytes(ip[2:4], "big")
            line = first if seq == 1 and not prefix else sys.stdin.readline()
            if not line:
                raise SystemExit(f"incomplete ClickHouse export: received {seq-1} of {limit} rows")
            if not line.endswith("\n"):
                raise SystemExit(f"truncated ClickHouse export at row {seq}")
            columns = line[:-1].split("\t")
            assert columns[:-1] == [RUN+str(seq), side, action, rule, src, dst, str(sport), str(dport),
                                    str(length), "1", "6", "238"], ("wrong event", seq)
            tag = b"\x04\x06"+ip[2:6]+b"\0"+ip[33:34]+ip[24:32]
            fields = columns[-1].split("|")
            assert len(fields) == 14 and fields[6] == hashlib.sha256(tag).hexdigest()[:32]
            assert fields[13] == ("010200000002" if deny else "010100000000")
            if deny:
                rules.add(rule)
                drops += 1
                hits = []
            else:
                number, *hits = expected.readline().decode().split()
                assert int(number) == local
            if hits:
                raw = sum(bool(rows[int(sid)][0] & ref["STREAM"]) for sid in hits)
                label = "GFW-HTTP" if not raw else "GFW-TCP" if raw == len(hits) else "GFW-WEB"
                assert fields[2] == label and fields[4] == "SID "+",".join(hits), ("wrong signature", seq)
                assert fields[10:12] == ["log", "1"]
                alerts += len(hits)
            else:
                assert not any(fields[k] for k in (2, 4, 10, 11))
        assert not sys.stdin.read(1)
        if prefix:
            assert (lan, drops, bits) == (admitted_lan, admitted_drops, admitted_bits)
            # Finish hashing the reference even if saturation interrupted
            # the first pass. Do not count unadmitted frames as verified.
            for _ in range(local, count):
                record = frames.read(16)
                size = struct.unpack("<4I", record)[2]
                assert 54 <= size <= 1514
                packet = frames.read(size)
                assert len(packet) == size
                digest.update(record)
                digest.update(packet)
            assert digest.hexdigest() == REPORT["pcap"]
            print(json.dumps(dict(status="rejected", rows=seq, wan=seq-lan, lan=lan,
                                  drops=drops, deny_rules=len(rules), alerts=alerts, wire_bits=bits,
                                  passes=passes, pcap=REPORT["pcap"]), sort_keys=True))
            raise SystemExit(42)
        assert not frames.read(1) and not expected.read(1)
    assert alerts == passes*REPORT["alerts"] and drops == passes*2*DENIES and len(rules) == 2*DENIES
    print(json.dumps(dict(rows=seq, wan=seq-lan, lan=lan, drops=drops, deny_rules=len(rules),
                          alerts=alerts, passes=passes, pcap=REPORT["pcap"]), sort_keys=True))


if __name__ == "__main__":
    if not __debug__ or sys.argv[1:] not in (["prepare"], ["verify"]):
        raise SystemExit("use flow-audit.py prepare or verify without -O")
    assert hashlib.sha256(Path("flow").read_bytes()).hexdigest() == REPORT["index"]
    for role, name in (("uri", "flow"), ("host", "new-http")):
        assert Path("smoke/policy-"+role).read_bytes() == Path(name).read_bytes()
    prepare() if sys.argv[1] == "prepare" else verify(int(os.environ.get("GFW_FILE_PASSES", "1")))
