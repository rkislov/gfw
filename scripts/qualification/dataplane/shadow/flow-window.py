"""Verify independent, simultaneous HTTP flows and tuple reuse with Suricata 8."""
import argparse
import gzip
from pathlib import Path
import runpy
import struct
import subprocess

uri = runpy.run_path(str(Path(__file__).with_name("uri-reference.py")))
tcp, dns = uri["tcp"], uri["dns"]
RULES = b'''alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"reply A"; flow:established,to_client; flowbits:isset,A; http.stat_code; content:"200"; sid:93; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"first"; flow:established,to_server; flowbits:set,A; http.uri; content:"/unit"; sid:82; rev:1;)
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"reply B"; flow:established,to_client; flowbits:isset,B; http.stat_code; content:"200"; file.data; content:"lamp"; nocase; fast_pattern; sid:73; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"second"; flow:established,to_server; flowbits:set,B; http.uri; content:"blue"; sid:62; rev:1;)
alert http $HOME_NET any -> any any (msg:"control"; flow:established,to_server; http.host; content:"host.invalid"; sid:52; rev:1;)
'''


def generate(rows, stream):
    if list(rows) != [93, 82, 73, 62, 52]:
        raise ValueError("unexpected dependencies")
    stream.write(dns["PCAP"])
    expected = []
    flows = 0

    def send(flow, side, flags, body=b"", repeat=False, hits=()):
        ports, seq = flow
        idx = len(expected)+1
        pkt = tcp["frame"](idx, side, ports[side], ports[1-side],
                           (seq[side]-len(body)*repeat) & 0xffffffff,
                           0 if flags == 2 else seq[1-side] & 0xffffffff, flags, body)
        if not repeat:
            seq[side] += len(body)+bool(flags & 2)
        stream.write(struct.pack("<4I", 1700000000+idx//1000, idx % 1000*1000, len(pkt), len(pkt))+pkt)
        expected.append([idx, *hits])

    line = b"HTTP/1.1 200 OK\r\n"
    headers = b"Content-Type: text/plain\r\nContent-Length: 8\r\n\r\n"
    for cut in range(len(line)):
        for generation in range(2):
            sessions = []
            for slot, path in enumerate((b"/unit-blue", b"/unit", b"/blue", b"/control")):
                # After RST, reopen every exact four-tuple without either flag.
                if generation:
                    path = b"/control"
                flow = ((21000+cut*4+slot, 80), [0xfffffff0+generation*90000, 3007+generation*90000])
                sessions.append((flow, path))
                flows += 1
                send(flow, 0, 2)
                send(flow, 1, 18)
                send(flow, 0, 16)
                request = b"GET "+path+b" HTTP/1.1\r\nHost: host.invalid\r\n\r\n"
                marks = ([82] if path.startswith(b"/unit") else [])+([62] if b"blue" in path else [])
                send(flow, 0, 24, request, hits=marks+[52])
                send(flow, 0, 24, request, repeat=True)
                send(flow, 1, 16)
            for flow, path in reversed(sessions):
                status = [93] if path.startswith(b"/unit") else []
                body = [73] if b"blue" in path else []
                if cut:
                    send(flow, 1, 24, line[:cut])
                    send(flow, 0, 16)
                for part, hits in ((line[cut:], status if cut < 8 else []),
                                   (headers, status if cut >= 8 else []),
                                   (b"xxLa", []), (b"Mpzz", body)):
                    send(flow, 1, 24, part, hits=hits)
                    send(flow, 1, 24, part, repeat=True)
                    send(flow, 0, 16)
                send(flow, 0, 20)
    return expected, flows


def verify(rows, checks, native, eve):
    expected, flows = checks
    for line, hits in zip(native.splitlines(), expected, strict=True):
        if list(map(int, line.split())) != hits:
            raise ValueError(f"mismatch {hits=} {line=}")
    return dict(dns["compare"](rows, [(0, False, False)]*len(expected), native, eve), flows=flows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--compiler", type=Path)
    action.add_argument("--replay", type=Path)
    parser.add_argument("--suricata", default="suricata")
    args = parser.parse_args()
    base = args.base
    if args.compiler:
        base.mkdir(parents=True, exist_ok=True)
        (base/"rules.gz").write_bytes(gzip.compress(RULES, mtime=0))
        for role in ("http", "flow"):
            image = subprocess.run([args.compiler.resolve(), f"--{role}-shadow-8", "192.0.2.0/24"],
                                   input=RULES, stdout=subprocess.PIPE, check=True)
            (base/role).write_bytes(image.stdout)
    else:
        dns["run"](base/"rules.gz", base/"flow", args.replay, args.suricata,
                   proto="http", magic=b"GFUD", config=uri["CONFIG"], generate=generate,
                   verify=verify, decode=uri["inventory"], companion=base/"http")
