"""Offline comparison of GFW's four private HTTP fixtures with Suricata.
The only input is the isolated lab pcap. The reference never opens a NIC.
"""
import argparse
import gzip
import hashlib
import json
import io
import itertools
from pathlib import Path
import runpy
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


def web_frames(data, check_method=False):
    """Derive URI and Host boundaries independently of the VPP capture reader."""
    offset, number = 24, 0
    seq, streams, expected = {}, {}, {}
    while offset < len(data):
        size = struct.unpack_from("<I", data, offset+8)[0]
        frame = data[offset+16:offset+16+size]
        offset += size+16
        number += 1
        port, dst, start = struct.unpack_from("!HHI", frame, 34)
        if dst != 8080:
            continue
        if frame[47] & 2:
            seq.setdefault(port, (start+1) & 0xffffffff)
            streams.setdefault(port, b"")
        payload = frame[34+4*(frame[46] >> 4):]
        if not payload:
            continue
        pos = (start-seq[port]) & 0xffffffff
        prior = streams[port]
        if pos > len(prior) or prior[pos:pos+len(payload)] != payload[:len(prior)-pos]:
            raise ValueError("ambiguous request capture")
        current = prior+payload[len(prior)-pos:]
        streams[port] = current
        for delimiter, selectors in (
                (b"\r\n", {8060: (131, 132), 8061: (131, 132)}),
                (b"\r\n\r\n", {8060: (121, 122), 8061: (121,), 8062: (131,), 8063: (121, 122)})):
            if delimiter == b"\r\n" and delimiter in current and delimiter not in prior:
                # The dedicated split at 8062 has no lookahead until the
                # last request segment. 8061 includes the first header byte.
                if port in (8061, 8062) and (len(prior) != 13 or
                        len(current)-current.index(delimiter)-2 != int(port == 8061)):
                    raise ValueError("unexpected URI lookahead fixture")
            if delimiter in current and delimiter not in prior:
                for suffix in selectors.get(port, ()):
                    expected[port, 4000000000+suffix] = number
    if len(expected) != 10 or len(set(expected.values())) != 5:
        raise ValueError("incomplete URI/Host fixture")
    if check_method:
        get = streams[8060].split(b"\r\n", 1)[0].split(b" ")
        post = streams[8062].split(b"\r\n", 1)[0].split(b" ")
        if (len(get) != 3 or get[0] != b"GET" or post != [b"POST", *get[1:]]
                or b"\r\nContent-Length: 0\r\n" not in streams[8062]):
            raise ValueError("the method control needs a GET and a bodyless POST for the same URI")
    return expected


def compare_web(events, expected, frames):
    actual, decoded = {}, []
    for event in events:
        if event["event_type"] == "stats":
            decoded.append(event["stats"]["decoder"]["pkts"])
        if event["event_type"] != "alert" or event["alert"]["signature_id"] == SID:
            continue
        key = event["src_port"], event["alert"]["signature_id"]
        if (key in actual or event["src_ip"] != "192.0.2.2" or event["dest_ip"] != "198.51.100.2"
                or event["dest_port"] != 8080 or event["alert"]["action"] != "allowed"):
            raise ValueError("duplicate or misdirected web alert")
        actual[key] = event["pcap_cnt"]
    if actual != expected or not decoded or decoded[-1] != frames:
        raise ValueError(f"HTTP request mismatch {expected=} {actual=} {decoded=}")


def run(pcap, program, web=None, full_et=False):
    if full_et and not web:
        raise ValueError("--full-et requires --web")
    with pcap.open("rb") as stream:
        payload = stream.read(24 + (16+1514)*2048 + 1)
    frames, ends = terminal_frames(payload)
    extra = b""
    if web:
        controls, snapshot, uri = web
        ref = runpy.run_path(str(Path(__file__).with_name("uri-reference.py")))
        image = uri.read_bytes()
        rows, skipped = ref["inventory"](image, image[:4])

        def protocol_for(row):
            return b"tcp" if row[0] & ref["STREAM"] else b"http"

        if full_et:
            with controls.open("rb") as first, gzip.open(snapshot, "rb") as other:
                local = first.read((4 << 20)+1)
                raw = other.read((128 << 20)+1)
            if len(raw) > 128 << 20 or len(local) > 4 << 20 or not local.endswith(b"\n"):
                raise ValueError("invalid ET snapshot or controls")
            ref["dns"]["select"](itertools.chain(io.BytesIO(local), io.BytesIO(raw)), rows, skipped, b"http", protocol_for)
            extra = local+raw
        else:
            with controls.open("rb") as first, gzip.open(snapshot, "rb") as other:
                extra = ref["dns"]["select"](itertools.chain(first, other), rows, skipped, b"http", protocol_for)
    with tempfile.TemporaryDirectory(prefix="gfw-file-") as work:
        base = Path(work)
        dump = base / "lan.pcap"
        dump.write_bytes(payload)
        config = base / "offline.yaml"
        yaml = """%YAML 1.1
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
"""
        if web:
            yaml = (yaml.replace("outputs:", ref["dns"]["ET_VARS"]+"""stream:
  inline: yes
outputs:""").replace("        - alert", "        - stats\n        - alert"))
        config.write_text(yaml)
        (base/"hashes.txt").write_text("".join(fixture(p)[1]+"\n" for p in (8060,8061)))
        rules = base/"http.rules"
        rules.write_text('alert http any any -> any any (msg:"GFW HTTP reference"; '
                         'flow:established,to_client; filesha256:hashes.txt; sid:%d; rev:1;)\n' % SID)
        if web:
            with rules.open("ab") as out:
                out.write(extra)
        result = subprocess.run(
            [program, "-c", config, "-r", dump, "--runmode", "single", "--init-errors-fatal",
             "-S", rules, "-l", base], cwd=base, timeout=180 if full_et else 60, check=True,
            stdout=subprocess.PIPE if full_et else None, stderr=subprocess.STDOUT if full_et else None)
        if full_et:
            loaded = f"1 rule files processed. {len(rows)+skipped+1} rules successfully loaded, 0 rules failed, 0 rules skipped"
            if result.stdout.count(loaded.encode()) != 1:
                raise ValueError("incomplete ET load")
            print(f"Full ET base={hashlib.sha256(raw).hexdigest()} local={hashlib.sha256(local).hexdigest()} "
                  f"loaded={len(rows)+skipped+1} file_ioc=1 failed=0 skipped=0")
        with (base/"eve.json").open() as stream:
            events = [json.loads(row) for row in stream]
            if web:
                compare_web(events, web_frames(payload, bool(rows[4000000132][0] & 12)), frames)
                events = [e for e in events if e["event_type"] != "alert" or e["alert"]["signature_id"] == SID]
            delta = compare(events, ends)
        if not all(1 <= ends[p]+shift <= frames for p, shift in delta.items()):
            raise ValueError("alert outside capture")
    print(f"HTTP reference pcap={hashlib.sha256(payload).hexdigest()} frames={frames} "
          "flows=4 objects=4 sha256_hits=3 clean=1")
    print("HTTP alert frame delta " + " ".join(f"{p}={n}" for p, n in delta.items()))
    if web:
        print(f"URI reference pcap={hashlib.sha256(payload).hexdigest()} frames={frames} "
              f"indexed={len(rows)} uri=5 host=5 differences=0")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path)
    parser.add_argument("--suricata", default="suricata")
    parser.add_argument("--full-et", action="store_true", help="load the complete pinned ET snapshot for --web")
    parser.add_argument("--web", nargs=3, type=Path, metavar=("CONTROLS", "RULES_GZ", "URI_INDEX"))
    args = parser.parse_args()
    run(args.pcap, args.suricata, args.web, args.full_et)
