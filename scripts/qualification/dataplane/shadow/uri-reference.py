"""Compare HTTP URI and Host alerts offline in a private network namespace."""
import argparse
from pathlib import Path
import runpy
import struct

tls = runpy.run_path(str(Path(__file__).with_name("tls-reference.py")))
tcp, dns = tls["tcp"], tls["dns"]
CONFIG = tls["CONFIG"].replace("tls:", "http:").replace(
    "default-rule-path:", '    HTTP_SERVERS: "$HOME_NET"\ndefault-rule-path:')


def inventory(image, magic):
    ident, count, skipped, home, bits = struct.unpack_from("!4sII4sI", image)
    if ident != magic or not 1 <= count <= 65536 or home != dns["HOME"] or bits != 24 << 24:
        raise ValueError("expected GFU8 for the reference network")
    rows, pos = {}, 20
    for _ in range(count):
        scope, sid = struct.unpack_from("!BI", image, pos)
        pos += 5
        if not sid or sid in rows or scope > 2:
            raise ValueError("ambiguous SID or scope")
        parts = []
        if scope:
            n = image[pos]
            pos += 1
            if not 1 <= n <= 8:
                raise ValueError("invalid number of terms")
            for j in range(n):
                size, fold, dist = struct.unpack_from("!BBH", image, pos)
                pos += 4
                literal = image[pos:pos+size]
                if dist == 65535:
                    if j < 2 or j+1 != n or parts[-1][1:] != (fold, 0):
                        raise ValueError("invalid whitespace pair")
                elif dist > (8193 if j else 0):
                    raise ValueError("invalid distance")
                if (not size or len(literal) != size or fold > 1
                        or any(c < 33 or c > 126 or c in b'%+#|\\\"' for c in literal)):
                    raise ValueError("invalid URI term")
                parts.append((literal, fold, dist))
                pos += size
        rows[sid] = scope, parts
    if pos != len(image) or not any(scope for scope, _ in rows.values()):
        raise ValueError("trailing bytes or no URI rules")
    return rows, skipped


def fixtures(rows, stream, hosts=None):
    # No sockets. Only inert labels and the rule's literal terms in an
    # ephemeral offline capture between documentation addresses.
    stream.write(dns["PCAP"])
    checks, flows = [], 0
    for sid, (scope, parts) in rows.items():
        if not scope:
            continue
        def build(swap=False, space=b"%20"):
            return b"/gfw~" + b"".join((space if dist == 65535 else b"~"*max(1, dist-1)) +
                                        (term.swapcase() if swap and fold else term)
                                        for term, fold, dist in parts)
        target, varied = build(), build(True, b"%20%20")
        cases = [target, varied, target, b"/gfw~", target, target[::-1],
                 target, target, target, varied, target, target]
        if parts[-1][2] == 65535:
            # Preserve both literals while changing only the separator.
            cases.extend([build(space=b""), build(space=b"~"), build(space=b"%20~%20")])
        for case, uri in enumerate(cases):
            client = 10000+flows
            flows += 1
            src, dst = (tcp["WAN"], tcp["LAN"]) if scope == 1 else (tcp["LAN"], tcp["WAN"])
            if case == 2:
                src = bytes((192, 0, 2, 4))
                dst = tcp["LAN"]
            if case == 4:
                src, dst = dst, src
            if case == 7:
                src, dst = tcp["WAN"], bytes((203, 0, 113, 9))
            if case == 5:
                uri = b"/gfw~"+uri.replace(b"02%", b"%20")
            ports = (client, 80)
            seq = [100000+client, 800000+client]

            def send(side, flags, data=b"", repeat=False, complete=False):
                number = len(checks)+1
                wire = tcp["frame"](number & 65535, side, ports[side], ports[1-side],
                                    seq[side]-(len(data) if repeat else 0),
                                    0 if flags == 2 else seq[1-side], flags, data, src, dst)
                if not repeat:
                    seq[side] += len(data)+bool(flags & 2)
                stream.write(struct.pack("<4I", 1700000000+number//1000, number % 1000*1000,
                                         len(wire), len(wire))+wire)
                # The two same-zone controls admit no alerts. In the
                # reversed direction, other SIDs can legitimately apply.
                checks.append((-sid if case == 4 else sid, not complete or case in (2, 7),
                               complete and case in (0, 1, 6, 8, 9, 10, 11)))

            send(0, 2)
            send(1, 18)
            send(0, 16)
            data = (b"GET " if case not in (1, 9) else b"HEAD ")+uri+b" HTTP/1.1\r\nHost: unit.invalid\r\n\r\n"
            if case >= 8:
                first = 3 if case == 11 else 7
                cut = data.index(b"Host:")+int(case == 10)
                send(0, 24, data[:first])
                send(1, 16)
                send(0, 24, data[first:cut], complete=case in (10, 11))
                send(0, 24, data[first:cut], repeat=True)
                send(1, 16)
                data = data[cut:]
            if case in (0, 6):
                cut = 4+len(uri)//2 if case == 0 else data.index(b"Host:")
                send(0, 24, data[:cut], complete=case == 6)
                send(0, 24, data[:cut], repeat=True)
                send(1, 16)
                data = data[cut:]
            send(0, 24, data, complete=case not in (6, 10, 11))
            send(1, 16)
            send(0, 20)
    if hosts is not None:
        if list(hosts) != [sid for sid, (scope, _) in rows.items() if not scope]:
            raise ValueError("Host and URI policy orders disagree")
        return tls["fixtures"](hosts, stream, "8", (checks, flows))
    return checks, flows


def verify(rows, corpus, native, eve):
    checks, flows = corpus
    result = tls["verify"](rows, corpus, native, eve)
    positives = {sid for sid, _, exact in checks if exact}
    if not positives or positives != rows.keys():
        raise ValueError("incomplete URI or Host corpus")
    uri_count = sum(bool(scope) for scope, _ in rows.values())
    return dict(result, uri_positive=uri_count, host_positive=len(rows)-uri_count)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rules", type=Path)
    parser.add_argument("host", type=Path)
    parser.add_argument("uri", type=Path)
    parser.add_argument("replay", type=Path)
    parser.add_argument("--suricata", default="suricata")
    parser.add_argument("--full-et", action="store_true", help="compare against all pinned rules, exit 2 for uncovered alerts")
    args = parser.parse_args()
    hosts, _ = dns["inventory"](args.host.read_bytes(), b"GFH8")
    dns["run"](args.rules, args.uri, args.replay, args.suricata, proto="http", magic=b"GFU8",
               config=CONFIG, generate=lambda rows, stream: fixtures(rows, stream, hosts),
               verify=verify, full_et=args.full_et, decode=inventory, companion=args.host)
