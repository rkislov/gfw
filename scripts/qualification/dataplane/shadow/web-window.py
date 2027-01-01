"""Check a pinned inline TCP window with independent per-packet expectations."""
import argparse
import gzip
from pathlib import Path
import runpy
import struct
import subprocess

uri = runpy.run_path(str(Path(__file__).with_name("uri-reference.py")))
tcp, dns = uri["tcp"], uri["dns"]
RULES = b'''alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"folded"; flow:established,to_server; content:"BlueLamp"; nocase; sid:41; rev:1;)
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"request"; flow:established,to_server; http.uri; content:"/unit"; sid:90; rev:1;)
alert tcp $EXTERNAL_NET any -> $HTTP_SERVERS $HTTP_PORTS (msg:"exact"; flow:established,to_server; content:"BlueLamp"; sid:12; rev:1;)
alert http $HOME_NET any -> any any (msg:"control"; flow:established,to_server; http.host; content:"host.invalid"; sid:52; rev:1;)
alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"out"; flow:established,to_server; content:"BlueLamp"; sid:38; rev:1;)
'''
WINDOW = 2560


def prepare(base, compiler):
    base.mkdir(parents=True, exist_ok=True)
    (base/"rules.gz").write_bytes(gzip.compress(RULES, mtime=0))
    for role in ("http", "web"):
        result = subprocess.run([compiler.resolve(), f"--{role}-shadow-8", "192.0.2.0/24"],
                                input=RULES, stdout=subprocess.PIPE, check=True)
        (base/role).write_bytes(result.stdout)


def generate(rows, stream):
    if list(rows) != [41, 90, 12, 52, 38]:
        raise ValueError("incomplete or reordered web rules")
    stream.write(dns["PCAP"])
    expected = []
    flows = 0
    prefix = b"GET /unit HTTP/1.1\r\nHost: host.invalid\r\nX-Note: "
    tail = b"\r\n\r\n"
    for src, dst in ((tcp["WAN"], tcp["LAN"]), (tcp["LAN"], tcp["WAN"])):
        for port in (80, 8080, 8081):
            for token in (b"BlueLamp", b"bluelamp", b"BlueLamx"):
                for cut in (0, 3, 8):
                    for padding in (0, WINDOW-9, WINDOW-8, WINDOW-7):
                        eligible = port in (80, 8080)
                        inbound = src == tcp["WAN"]
                        ports = (20000+flows, port)
                        seq = [0xfffffff0, 91000]
                        flows += 1
                        data = bytearray()

                        def send(side, flags, body=b"", repeat=False):
                            index = len(expected)+1
                            packet = tcp["frame"](index, side, ports[side], ports[1-side],
                                                  (seq[side] - len(body)*repeat) & 0xffffffff,
                                                  0 if flags == 2 else seq[1-side] & 0xffffffff,
                                                  flags, body, src, dst)
                            stream.write(struct.pack("<4I", 1700000000+index//1000, index % 1000*1000,
                                                     len(packet), len(packet))+packet)
                            hits = []
                            if not repeat:
                                seq[side] += len(body)+bool(flags & 2)
                            if side == 0 and body:
                                first = not data
                                if not repeat:
                                    data.extend(body)
                                window = data[-WINDOW:]
                                if inbound and eligible and b"bluelamp" in window.lower():
                                    hits.append(41)
                                if inbound and first:
                                    hits.append(90)
                                if eligible and b"BlueLamp" in window:
                                    hits.append(12 if inbound else 38)
                                if not inbound and data.endswith(tail):
                                    if 38 in hits:
                                        hits.insert(0, 52)
                                    else:
                                        hits.append(52)
                            expected.append(hits)

                        send(0, 2)
                        send(1, 18)
                        send(0, 16)
                        for part in (prefix+token[:cut], token[cut:], b"x"*padding):
                            for at in range(0, len(part), 1300):
                                block = part[at:at+1300]
                                send(0, 24, block)
                                send(0, 24, block, repeat=True)
                                send(1, 16)
                        send(0, 24, tail)
                        send(1, 16)
                        send(1, 24, b"BlueLamp")
                        send(0, 16)
                        send(0, 20)
    return expected, flows


def verify(rows, checks, native, eve):
    expected, flows = checks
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
        config = uri["CONFIG"].split("vars:", 1)[0]+dns["ET_VARS"]+"default-rule-path:"+uri["CONFIG"].split("default-rule-path:", 1)[1]
        config = config.replace("depth: 1mb", f"depth: 1mb\n    randomize-chunk-size: no\n    toserver-chunk-size: {WINDOW}")
        dns["run"](args.base/"rules.gz", args.base/"web", args.replay, args.suricata,
                   proto="http", magic=b"GFUC", config=config, generate=generate,
                   verify=verify, decode=uri["inventory"], companion=args.base/"http",
                   protocol_for=lambda rule: b"tcp" if rule[0] & uri["STREAM"] else b"http")
