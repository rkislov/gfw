"""Compare the native DNS index with the original indexed alerts, offline.

This tool does no DNS resolution. Run inside a fresh network namespace.
The original rules and the generated packet bodies stay in a private directory.
"""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

HOME = bytes([192, 0, 2, 0])
PCAP = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)


def inventory(image, magic_expected=b"GFD1"):
    magic, count, skipped, home, bits = struct.unpack_from("!4sII4sI", image)
    if magic != magic_expected or not 1 <= count <= 65536 or home != HOME or bits != 24 << 24:
        raise ValueError("expected name index for 192.0.2.0/24")
    rows, offset = {}, 20
    for _ in range(count):
        sid, length, flags, size = struct.unpack_from("!IBBH", image, offset)
        offset += 8
        literal = image[offset:offset+length]
        if (not sid or sid in rows or not 1 <= length <= 254 or len(literal) != length or flags > (255 if magic_expected == b"GFH8" else 63 if magic_expected == b"GFD1" else 31)
                or magic_expected in (b"GFH7", b"GFH8") and (flags & 1 or literal.lower() != literal)
                or (size and not length <= size <= 254)):
            raise ValueError("ambiguous or invalid index")
        rows[sid] = literal, flags, size
        offset += length
        if flags & 128:
            if flags & 96 or offset >= len(image) or not 1 <= image[offset] <= 63:
                raise ValueError("invalid Host header mask")
            rows[sid] += (image[offset],)
            offset += 1
        if flags & 32:
            if offset >= len(image) or not 1 <= image[offset] <= 4:
                raise ValueError("invalid exclusion count")
            term_count = image[offset]
            offset += 1
            terms = []
            for _ in range(term_count):
                n, mode, depth = struct.unpack_from("!BBB", image, offset)
                offset += 3
                if (not 1 <= n <= 253 or offset+n > len(image) or mode & ~9
                        or magic_expected == b"GFH8" and mode & 1
                        or depth and (depth < n or mode & 8 and (magic != b"GFH8" or depth != n))):
                    raise ValueError("invalid exclusion")
                terms.append((image[offset:offset+n], mode, depth))
                offset += n
            rows[sid] += (tuple(terms),)
        if flags & 64:
            mode, count_alt = struct.unpack_from("!BB", image, offset)
            offset += 2
            if (not 2 <= count_alt <= 16 or mode > 3 or flags & 14 or size
                    or mode & 1 and flags & 32):
                raise ValueError("invalid Host alternative mode")
            words = []
            for _ in range(count_alt):
                length, = struct.unpack_from("!B", image, offset)
                offset += 1
                word = image[offset:offset+length]
                if (not 1 <= length <= 253 or len(word) != length or b".." in word
                        or not re.fullmatch(rb"[a-z0-9.-]+", word)):
                    raise ValueError("invalid Host alternative")
                words.append(word)
                offset += length
            if not flags & 32:
                rows[sid] += ((),)
            rows[sid] += ((mode, tuple(words)),)
    if offset != len(image):
        raise ValueError("trailing bytes in index")
    return rows, skipped


def select(lines, rules, skipped, proto=b"dns", protocol_for=None):
    selected, active = {}, 0
    for line in lines:
        line = line.strip()
        if not line or line.startswith(b"#"):
            continue
        active += 1
        ids = re.findall(rb"(?:[;(])\s*sid:\s*([0-9]+)\s*;", line)
        for sid in map(int, ids):
            if sid in rules:
                expected = protocol_for(rules[sid]) if protocol_for else proto
                if sid in selected or len(ids) != 1 or not line.startswith(b"alert "+expected+b" "):
                    raise ValueError(f"ambiguous SID {sid}")
                selected[sid] = line
    if list(selected) != list(rules) or active != len(rules)+skipped:
        raise ValueError("rules do not correspond to this index")
    return b"\n".join(selected.values())+b"\n"


def valid(name):
    return len(name) <= 253 and all(0 < len(part) <= 63 for part in name.split(b"."))


def positive(sid, literal, flags, size):
    # A dot introduced by dotprefix does not occupy space on the wire.
    target = size - bool(flags & 2) if size else 0
    base = literal.removeprefix(b".") if flags & 2 else literal
    if base.startswith(b"."):
        base = b"x"+base
    if base.endswith(b"."):
        base += b"x"
    if not target:
        target = len(base)
    if target >= len(base):
        extra = target-len(base)
        for n in range(extra+1):
            name = b"x"*n+base+b"x"*(extra-n)
            if not valid(name):
                continue
            buf = b"."+name if flags & 2 else name
            if ((flags & 4 and not buf.startswith(literal)) or
                    (flags & 8 and not buf.endswith(literal)) or literal not in buf):
                continue
            return name
    raise ValueError(f"no positive DNS fixture for SID {sid}")


def packet(number, name, external=False, internal_dst=False):
    if not valid(name):
        raise ValueError("invalid DNS fixture")
    q = b"".join(bytes([len(s)])+s for s in name.split(b"."))+b"\0"
    dns = struct.pack("!6H", number & 65535, 256, 1, 0, 0, 0)+q+struct.pack("!HH", 1, 1)
    udp = struct.pack("!HHHH", 1024+number % 64000, 53, len(dns)+8, 0)+dns
    src = bytes([203, 0, 113, 1]) if external else HOME[:3]+bytes([1+number//64000])
    ip = struct.pack("!BBHHHBBH4s4s", 69, 0, 20+len(udp), 0, 0x4000, 64, 17,
                     0, src, HOME[:3]+b"\x05" if internal_dst else bytes([198, 51, 100, 2]))
    total = sum(struct.unpack("!10H", ip))
    while total > 65535:
        total = (total & 65535)+(total >> 16)
    frame = bytes.fromhex("0200000000020200000000010800")+ip[:10]+struct.pack("!H", 65535-total)+ip[12:]+udp
    return struct.pack("<4I", 1700000000+number//1000, number%1000*1000, len(frame), len(frame))+frame


def fixtures(rows, stream):
    stream.write(PCAP)
    checks = []
    for sid, spec in rows.items():
        name = positive(sid, *spec[:3])
        # Keep an explicit expected positive and an out-of-HOME_NET negative
        # per SID. Other controls can legitimately hit unrelated signatures.
        for value, external in ((name, False), (name, True), (name.swapcase(), False),
                                (b"x."+name, False), (name+b".invalid", False)):
            if valid(value):
                checks.append((sid, external, value == name))
                stream.write(packet(len(checks), value, external))
        if spec[1] & 16:
            checks.append((-sid, False, False))
            stream.write(packet(len(checks), name, internal_dst=True))
        if spec[1] & 32:
            for term, _, _ in spec[3]:
                for variant in (term, term.swapcase(), b"x."+term, term+b".invalid"):
                    if not variant or len(variant) > 253:
                        continue
                    if variant.startswith(b"."):
                        variant = b"x"+variant
                    if valid(variant):
                        checks.append((sid, False, False))
                        stream.write(packet(len(checks), variant))
    return checks


def prior_fixtures(prior, rows, stream):
    if not prior.items() <= rows.items():
        raise ValueError("changed or missing prior predicates")
    return fixtures(prior, stream)


def compare(rows, checks, native, eve, *, early_stream_sids=frozenset()):
    expected = [set() for _ in checks]
    decoded = None
    for event in eve:
        if event["event_type"] == "stats":
            decoded = event["stats"]["decoder"]["pkts"]
            continue
        if event["event_type"] != "alert":
            continue
        index = event["pcap_cnt"]-1
        sid = event["alert"]["signature_id"]
        if (not 0 <= index < len(checks) or sid not in rows or sid in expected[index]
                or event["alert"]["action"] != "allowed"):
            raise ValueError("invalid, duplicate or blocking reference alert")
        expected[index].add(sid)
    if decoded != len(checks):
        raise ValueError(f"incomplete reference replay {decoded=} expected={len(checks)}")
    order = {sid: i for i, sid in enumerate(rows)}
    actual = native.splitlines()
    if len(actual) != len(checks):
        raise ValueError("incomplete replay")
    missing = extra = bad_order = uncovered = 0
    examples = []
    for i, ((sid, external, exact), ref, line) in enumerate(zip(checks, expected, actual), 1):
        seq, *hits = map(int, line.split())
        if seq != i or len(hits) != len(set(hits)) or not set(hits) <= rows.keys():
            raise ValueError("bad native frame or SID")
        missing += len(ref-set(hits))
        extra += len(set(hits)-ref)
        bad_order += hits != sorted(hits, key=order.get)
        # A TCP literal can already match before a complete HTTP buffer.
        # Always compare the entire per-packet SID set against the reference.
        invalid = bool(ref - early_stream_sids) if external else (exact and sid not in ref or sid < 0 and -sid in ref)
        uncovered += invalid
        if (invalid or set(hits) != ref) and len(examples) < 6:
            examples.append((i, sid, sorted(ref), hits))
    if missing or extra or uncovered or bad_order:
        raise ValueError(f"{missing=} {extra=} {uncovered=} {bad_order=} {examples=}")
    return dict(packets=len(checks), alerts=sum(map(len, expected)),
                multiple=sum(len(s)>1 for s in expected), clean=expected.count(set()))


CONFIG = """%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "[192.0.2.0/24]"
default-rule-path: .
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types: [alert, stats]
app-layer:
  protocols:
    dns:
      udp:
        enabled: yes
"""


# Address and port groups of the GFW lab (internal/ids/runtime_linux.go).
ET_VARS = """vars:
  address-groups:
    HOME_NET: "[192.0.2.0/24]"
    HTTP_SERVERS: "$HOME_NET"
    EXTERNAL_NET: "!$HOME_NET"
    DNS_SERVERS: "$HOME_NET"
    SMTP_SERVERS: "$HOME_NET"
    SQL_SERVERS: "$HOME_NET"
    TELNET_SERVERS: "$HOME_NET"
    DNP3_SERVER: "$HOME_NET"
    DNP3_CLIENT: "$HOME_NET"
    MODBUS_CLIENT: "$HOME_NET"
    MODBUS_SERVER: "$HOME_NET"
    ENIP_CLIENT: "$HOME_NET"
    ENIP_SERVER: "$HOME_NET"
  port-groups:
    HTTP_PORTS: "[80,8080]"
    SHELLCODE_PORTS: "!80"
    ORACLE_PORTS: 1521
    SSH_PORTS: 22
    DNP3_PORTS: 20000
    MODBUS_PORTS: 502
    FILE_DATA_PORTS: "[$HTTP_PORTS,110,143]"
"""


def indexed_events(events, rows, frames, outside):
    """Report unrepresented alerts separately. They always fail full equivalence."""
    for event in events:
        if event["event_type"] != "alert" or event["alert"]["signature_id"] in rows:
            yield event
            continue
        sid = event["alert"]["signature_id"]
        frame = event.get("pcap_cnt", 0)
        if not (0 < sid <= 0xffffffff and 1 <= frame <= frames and event["alert"]["action"] == "allowed"):
            raise ValueError("invalid unrepresented alert")
        item = outside.setdefault(sid, dict(count=0, first=frame))
        item["count"] += 1


def run(rules, image, replay, suricata, *, proto="dns", magic=b"GFD1", config=CONFIG,
        generate=fixtures, verify=compare, decode=inventory, companion=None, full_et=False, protocol_for=None):
    data = image.read_bytes()
    rows, skipped = decode(data, magic)
    with gzip.open(rules, "rb") as stream:
        if full_et:
            chosen = stream.read((128 << 20)+1)
            if len(chosen) > 128 << 20:
                raise ValueError("oversized ET snapshot")
            select(io.BytesIO(chosen), rows, skipped, proto.encode(), protocol_for)
            config = config.split("vars:", 1)[0]+ET_VARS+"default-rule-path:"+config.split("default-rule-path:", 1)[1]
        else:
            chosen = select(stream, rows, skipped, proto.encode(), protocol_for)
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        pcap = base/f"{proto}.pcap"
        with pcap.open("wb") as stream:
            checks = generate(rows, stream)
        (base/f"{proto}.rules").write_bytes(chosen)
        (base/f"{proto}.yaml").write_text(config)
        with pcap.open("rb") as stream:
            args = [replay.resolve(), image.resolve()]
            if companion is not None:
                args.insert(1, companion.resolve())
            native = subprocess.run(args, stdin=stream, cwd=base,
                                    stdout=subprocess.PIPE, timeout=60, check=True).stdout
        proc = subprocess.run(
            [suricata, "-c", f"{proto}.yaml", "-S", f"{proto}.rules", "-l", ".",
             "--init-errors-fatal", "--runmode", "single", "-r", pcap],
            cwd=base, timeout=300, check=True, stdout=subprocess.PIPE if full_et else None,
            stderr=subprocess.STDOUT if full_et else None)
        outside = {}
        if full_et:
            loaded = f"1 rule files processed. {len(rows)+skipped} rules successfully loaded, 0 rules failed, 0 rules skipped"
            if proc.stdout.count(loaded.encode()) != 1:
                raise ValueError("incomplete ET load")
        with (base/"eve.json").open() as stream:
            events = (json.loads(row) for row in stream)
            if full_et:
                events = indexed_events(events, rows, len(checks[0]) if companion or proto != "dns" else len(checks), outside)
            result = verify(rows, checks, native, events)
        if full_et:
            result.update(loaded=len(rows)+skipped, outside=outside,
                          outside_alerts=sum(item["count"] for item in outside.values()))
        print(json.dumps(dict(**result, indexed=len(rows), unsupported=skipped,
                              pcap=hashlib.sha256(pcap.read_bytes()).hexdigest(),
                              rules=hashlib.sha256(chosen).hexdigest(),
                              index=hashlib.sha256(data).hexdigest()), sort_keys=True))
        if outside:
            raise SystemExit(2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rules", type=Path)
    parser.add_argument("image", type=Path)
    parser.add_argument("replay", type=Path)
    parser.add_argument("--suricata", default="suricata")
    parser.add_argument("--corpus-index", type=Path, help="replay the exact earlier DNS corpus against this index")
    parser.add_argument("--full-et", action="store_true", help="compare against all pinned rules, exit 2 for uncovered alerts")
    args = parser.parse_args()
    generate = fixtures
    if args.corpus_index:
        prior, _ = inventory(args.corpus_index.read_bytes())

        def generate(rows, stream):
            return prior_fixtures(prior, rows, stream)
    run(args.rules, args.image, args.replay, args.suricata, full_et=args.full_et, generate=generate)
