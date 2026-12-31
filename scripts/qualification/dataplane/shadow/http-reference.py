"""Offline comparison of GFW's four private HTTP fixtures with Suricata.
The only input is the isolated lab pcap. The reference never opens a NIC.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

SID = 4000000207


def fixture(port):
    if port == 8060:
        body = b"gfw-test" * 512
    else:
        body = bytes(range(256)) * 256
    if port == 8062:
        body = body[:-1] + b"\0"
    return len(body), hashlib.sha256(body).hexdigest()


def terminal_frames(data):
    """Find the frame closing the last hole, discounting retransmissions."""
    if (len(data) < 24 or data[:8] != b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00"
            or struct.unpack_from("<I", data, 20)[0] != 1):
        raise ValueError("invalid Ethernet pcap")
    offset, frames, final = 24, 0, {}
    starts, payload = {}, {p: {} for p in range(8060, 8064)}
    while offset < len(data):
        if len(data)-offset < 16:
            raise ValueError("truncated packet header")
        _, _, n, original = struct.unpack_from("<IIII", data, offset)
        offset += 16
        frame = data[offset:offset+n]
        offset += n
        frames += 1
        if n != original or len(frame) != n or not 54 <= n <= 1514 or frames > 2048:
            raise ValueError("incomplete test frame")
        tcp_end = 34 + 4*(frame[46] >> 4)
        if (frame[12:15] != b"\x08\x00\x45" or frame[23] != 6 or not 54 <= tcp_end <= n
                or int.from_bytes(frame[16:18], "big") != n-14
                or int.from_bytes(frame[20:22], "big") & 0xbfff):
            raise ValueError("not a TCP fixture")
        src, dst = struct.unpack_from("!HH", frame, 34)
        if src == 8080 and 8060 <= dst <= 8063 and frame[26:34] == bytes([198,51,100,2,192,0,2,2]):
            seq = int.from_bytes(frame[38:42], "big")
            if frame[47] & 2:
                first = (seq+1) & 0xffffffff
                if not frame[47] & 16 or n != tcp_end or starts.setdefault(dst, first) != first:
                    raise ValueError("invalid SYN ACK")
            if dst not in starts or frame[47] & 4:
                raise ValueError("untracked or reset transfer")
            if n > tcp_end:
                at = (seq-starts[dst]) & 0xffffffff
                if at + n - tcp_end > 70 << 10:
                    raise ValueError("TCP fixture too long")
                for i, b in enumerate(frame[tcp_end:], at):
                    if i not in payload[dst]:
                        final[dst] = frames
                        payload[dst][i] = b
                    elif payload[dst][i] != b:
                        raise ValueError("conflicting payload")
        elif not (dst == 8080 and 8060 <= src <= 8063 and frame[26:34] == bytes([192,0,2,2,198,51,100,2])):
            raise ValueError("non-lab flow")
    if any(not body or len(body) != max(body)+1 for body in payload.values()):
        raise ValueError("missing HTTP transfer")
    return frames, final


def compare(events, ends):
    objects, hits = {}, {}
    for e in events:
        kind = e["event_type"]
        if kind not in ("alert", "fileinfo"):
            continue
        if e["src_ip"] != "198.51.100.2" or e["dest_ip"] != "192.0.2.2" or e["src_port"] != 8080:
            raise ValueError("unexpected file direction")
        port = e["dest_port"]
        if kind == "fileinfo":
            info = e["fileinfo"]
            if port in objects or info["state"] != "CLOSED" or info.get("gaps", False):
                raise ValueError("duplicate or incomplete file")
            objects[port] = (info["size"], info["sha256"])
        else:
            if port in hits or e["alert"]["signature_id"] != SID:
                raise ValueError("unexpected indicator")
            hits[port] = e["pcap_cnt"]
    if objects != {p: fixture(p) for p in range(8060,8064)} or set(hits) != {8060,8061,8063}:
        raise ValueError(f"file mismatch: objects={objects} alerts={hits}")
    return {p: hits[p]-ends[p] for p in sorted(hits)}


def run(pcap, program):
    with pcap.open("rb") as stream:
        payload = stream.read(24 + (16+1514)*2048 + 1)
    frames, ends = terminal_frames(payload)
    with tempfile.TemporaryDirectory(prefix="gfw-file-") as work:
        base = Path(work)
        dump = base / "lan.pcap"
        dump.write_bytes(payload)
        config = base / "offline.yaml"
        config.write_text("""%YAML 1.1
---
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert
        - files:
            force-magic: no
            force-hash: [sha256]
app-layer:
  protocols:
    http:
      enabled: yes
      libhtp:
        default-config:
          response-body-limit: 1mb
""")
        (base/"hashes.txt").write_text("".join(fixture(p)[1]+"\n" for p in (8060,8061)))
        rules = base/"http.rules"
        rules.write_text('alert http any any -> any any (msg:"GFW HTTP reference"; '
                         'flow:established,to_client; filesha256:hashes.txt; sid:%d; rev:1;)\n' % SID)
        subprocess.run([program, "-c", config, "-r", dump, "--runmode", "single",
                        "--init-errors-fatal", "-S", rules, "-l", base], cwd=base,
                       timeout=60, check=True)
        with (base/"eve.json").open() as stream:
            delta = compare((json.loads(row) for row in stream), ends)
        if not all(1 <= ends[p]+shift <= frames for p, shift in delta.items()):
            raise ValueError("alert outside capture")
    print(f"HTTP reference pcap={hashlib.sha256(payload).hexdigest()} frames={frames} "
          "flows=4 objects=4 sha256_hits=3 clean=1")
    print("HTTP alert frame delta " + " ".join(f"{p}={n}" for p, n in delta.items()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path)
    parser.add_argument("--suricata", default="suricata")
    args = parser.parse_args()
    run(args.pcap, args.suricata)
