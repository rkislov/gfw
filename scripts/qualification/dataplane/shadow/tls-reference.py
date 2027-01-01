"""Offline TLS SNI and HTTP Host comparison. No sockets or DNS. Run in a private network namespace."""
import argparse
from pathlib import Path
import runpy
import struct

dns = runpy.run_path(str(Path(__file__).with_name("dns-reference.py")))
tcp = runpy.run_path(str(Path(__file__).with_name("tcp-pcap.py")))
CONFIG = dns["CONFIG"].split("app-layer:")[0].replace('default-rule-path:',
    '    EXTERNAL_NET: "!$HOME_NET"\ndefault-rule-path:') + """stream:
  inline: yes
  reassembly:
    depth: 1mb
app-layer:
  protocols:
    tls:
      enabled: yes
"""


def hello(name, split=False):
    n = len(name)
    ext = struct.pack("!HHHBH", 0, n+5, n+3, 0, n)+name
    body = (b"\x03\x03"+bytes(range(32))+bytes.fromhex("00 0002 c02f 0100")
            + struct.pack("!H", len(ext))+ext)
    data = b"\x01"+len(body).to_bytes(3, "big")+body
    parts = (data[:45], data[45:]) if split else (data,)
    return b"".join(struct.pack("!BHH", 22, 769, len(x))+x for x in parts)


def fixtures(rows, stream, http=False, prior=None):
    if prior is None:
        stream.write(dns["PCAP"])
        checks, flows = [], 0
    else:
        checks, flows = prior
    for sid, spec in rows.items():
        name = dns["positive"](sid, *spec)
        if name.endswith(b"-"):
            name += b"x"
        if name.startswith(b"-"):
            name = b"x"+name
        cases = (name, name, name, name.swapcase(), b"x."+name, name+b".invalid", name)
        if http:
            cases += (name.swapcase(),)
        for case, value in enumerate(cases):
            if not dns["valid"](value):
                continue
            client = 10000+flows % 54000
            lan = bytes((203, 0, 113, 1)) if case == 1 else tcp["LAN"]
            wan = bytes((192, 0, 2, 3)) if case == 2 else tcp["WAN"]
            # Keep each TCP tuple unique when the corpus exceeds the port range.
            lan = lan[:3]+bytes([lan[3]+flows//54000])
            flows += 1
            seq = [100000+client, 800000+client]
            ports = (client, 80 if http else 443)

            def send(side, flags, data=b"", repeat=False, complete=False):
                number = len(checks)+1
                wire = tcp["frame"](number & 65535, side, ports[side], ports[1-side],
                                    seq[side]-(len(data) if repeat else 0),
                                    0 if flags == 2 else seq[1-side], flags, data, lan, wan)
                if not repeat:
                    seq[side] += len(data)+bool(flags & 2)
                stream.write(struct.pack("<4I", 1700000000+number//1000, number % 1000*1000,
                                         len(wire), len(wire))+wire)
                # No alerts on handshake, replies, repeated or incomplete bytes.
                checks.append((sid, not complete or case == 1,
                               complete and (case in (0, 6) or http and case == 3 or http == "8" and case == 7)))

            send(0, 2)
            send(1, 18)
            send(0, 16)
            if http:
                host = value+b":8080" if case in (6, 7) else value
                data = (b"GET /audit HTTP/1.1\r\nhOsT: "+host+b"\r\nConnection: close\r\n\r\n")
            else:
                data = hello(value, split=case == 6)
            if case == 0:
                cut = (data.index(b"hOsT: ")+6+len(value)//2 if http else len(data)-max(1, len(value)//2))
                send(0, 24, data[:cut])
                send(0, 24, data[:cut], repeat=True)
                send(1, 16)
                data = data[cut:]
            send(0, 24, data, complete=True)
            if case == 2 and spec[1] & 16:
                # A non-EXTERNAL signature may legitimately match this name.
                checks[-1] = (-sid, False, False)
            send(1, 16)
            send(0, 20)
    return checks, flows


def verify(rows, corpus, native, eve):
    checks, flows = corpus
    for (sid, _, _), line in zip(checks, native.splitlines()):
        if sid < 0 and -sid in map(int, line.split()[1:]):
            raise ValueError(f"HOME_NET destination matched external-only SID {-sid}")
    result = dns["compare"](rows, checks, native, eve)
    return dict(result, flows=flows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rules", type=Path)
    parser.add_argument("image", type=Path)
    parser.add_argument("replay", type=Path)
    parser.add_argument("--suricata", default="suricata")
    parser.add_argument("--http-host", choices=["7", "8"])
    parser.add_argument("--full-et", action="store_true", help="compare against all pinned rules, exit 2 for uncovered alerts")
    args = parser.parse_args()
    http = args.http_host
    dns["run"](args.rules, args.image, args.replay, args.suricata,
               proto="http" if http else "tls", magic=("GFH"+http).encode() if http else b"GFT1",
               config=CONFIG.replace("tls:", "http:") if http else CONFIG,
               generate=lambda rows, stream: fixtures(rows, stream, http), verify=verify, full_et=args.full_et)
