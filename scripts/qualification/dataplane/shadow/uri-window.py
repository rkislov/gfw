"""Differential check of bounded URI matches on synthetic, offline TCP streams."""
import argparse
import gzip
from pathlib import Path
import runpy
import struct
import subprocess

uri = runpy.run_path(str(Path(__file__).with_name("uri-reference.py")))
tcp, dns = uri["tcp"], uri["dns"]
WINDOWS = {100 + i: pair for i, pair in enumerate(
    (d, w) for d in (0, 1, 3, 6) for w in (4, 8))}


def prepare(base, compiler):
    rules = ['alert http $HOME_NET any -> any any (msg:"control"; flow:established,to_server; '
             'http.host; content:"control.invalid"; sid:99; rev:1;)']
    for sid, (distance, within) in WINDOWS.items():
        rules.append('alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"window"; '
                     'flow:established,to_server; http.uri; content:"/"; content:".dat"; '
                     f'distance:{distance}; within:{within}; endswith; '
                     r'pcre:"/\/(?:[a-z]{1,16})?\.dat$/"; ' + f'sid:{sid}; rev:1;)')
    raw = ("\n".join(rules)+"\n").encode()
    base.mkdir(parents=True, exist_ok=True)
    (base/"rules.gz").write_bytes(gzip.compress(raw, mtime=0))
    for role in ("http", "uri"):
        result = subprocess.run([compiler.resolve(), f"--{role}-shadow-8", "192.0.2.0/24"],
                                input=raw, stdout=subprocess.PIPE, check=True)
        (base/role).write_bytes(result.stdout)


def generate(rows, stream):
    if list(rows) != [99, *WINDOWS]:
        raise ValueError("incomplete or reordered window rules")
    stream.write(dns["PCAP"])
    expected = []
    flows = 0
    for prefix in (b"/", b"/ab/", b"/longprefix/"):
        for stem in range(17):
            path = prefix + b"a"*stem + b".dat"
            # Every slash is a candidate. The last literal must end at URI end.
            gaps = [len(path)-i-5 for i, c in enumerate(path) if c == 47]
            hits = [sid for sid, (distance, within) in WINDOWS.items()
                    if any(distance <= gap <= distance+within-4 for gap in gaps)]
            for split in (False, True):
                ports, seq = (20000+flows, 80), [11000, 91000]
                flows += 1
                request = b"GET "+path+b" HTTP/1.1\r\nHost: unit.invalid\r\n\r\n"
                chunks = [request[:len(path)+2], request[len(path)+2:]] if split else [request]
                segments = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
                segments.extend((0, 24, chunk) for chunk in chunks)
                segments.extend([(1, 16, b""), (0, 20, b"")])
                for i, (side, flags, data) in enumerate(segments):
                    number = len(expected)+1
                    frame = tcp["frame"](number, side, ports[side], ports[1-side], seq[side],
                                         0 if flags == 2 else seq[1-side], flags, data,
                                         tcp["LAN"], tcp["WAN"])
                    seq[side] += len(data) + bool(flags & 2)
                    stream.write(struct.pack("<4I", 1700000000, number*1000, len(frame), len(frame))+frame)
                    expected.append(hits if i == len(segments)-3 else [])
    return expected, flows


def verify(rows, corpus, native, eve):
    expected, flows = corpus
    for frame, (line, hits) in enumerate(zip(native.splitlines(), expected, strict=True), 1):
        if list(map(int, line.split())) != [frame, *hits]:
            raise ValueError(f"window mismatch {frame=} {hits=} {line=}")
    return dict(dns["compare"](rows, [(0, False, False)]*len(expected), native, eve), flows=flows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--compiler", type=Path)
    action.add_argument("--replay", type=Path)
    parser.add_argument("--suricata", default="suricata")
    args = parser.parse_args()
    if args.compiler:
        prepare(args.base, args.compiler)
    else:
        dns["run"](args.base/"rules.gz", args.base/"uri", args.replay, args.suricata,
                   proto="http", magic=b"GFUB", config=uri["CONFIG"], generate=generate,
                   verify=verify, decode=uri["inventory"], companion=args.base/"http")
