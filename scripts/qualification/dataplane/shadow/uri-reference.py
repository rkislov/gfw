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
    if ident not in (b"GFU8", b"GFU9", b"GFUA") or ident != magic or not 1 <= count <= 65536 or home != dns["HOME"] or bits != 24 << 24:
        raise ValueError("expected GFU8, GFU9 or GFUA for the reference network")
    rows, pos = {}, 20
    for _ in range(count):
        scope, sid = struct.unpack_from("!BI", image, pos)
        pos += 5
        if (not sid or sid in rows or scope > {b"GFU8": 2, b"GFU9": 127, b"GFUA": 255}[ident]
                or scope and not scope & 3):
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
                    if scope & 32 or j < 2 or j+1 != n or parts[-1][1:] != (fold, 0):
                        raise ValueError("invalid whitespace pair")
                elif dist > (8193 if j else 0):
                    raise ValueError("invalid distance")
                if (not size or len(literal) != size or fold > 1
                        or any(c < 33 or c > 126 or c in b'%+#|\\\"' for c in literal)):
                    raise ValueError("invalid URI term")
                if not j and scope & 16 and not literal.startswith(b"/"):
                    raise ValueError("invalid origin-form prefix")
                parts.append((literal, fold, dist))
                pos += size
        if scope & 64:
            if pos >= len(image) or not 1 <= image[pos] <= 63:
                raise ValueError("invalid URI header mask")
            scope |= image[pos] << 8
            pos += 1
        if scope & 128:
            ext, = struct.unpack_from("!B", image, pos)
            pos += 1
            if (not 1 <= ext <= 7 or ext & 1 and (scope & 124 or ext & 2)
                    or ext & 4 and scope & 3 != 1):
                raise ValueError("invalid URI extension")
            scope |= ext << 16
            if ext & 2:
                minimum, = struct.unpack_from("!H", image, pos)
                pos += 2
                if not 1 <= minimum < 8192:
                    raise ValueError("invalid URI size limit")
                scope |= minimum << 24
        rows[sid] = scope, parts
    if pos != len(image) or not any(scope for scope, _ in rows.values()):
        raise ValueError("trailing bytes or no URI rules")
    return rows, skipped


def fixtures(rows, stream, hosts=None):
    # No sockets. Only inert labels and the rule's literal terms in an
    # ephemeral offline capture between documentation addresses.
    stream.write(dns["PCAP"])
    checks, flows = [], 0
    for sid, (criteria, parts) in rows.items():
        scope = criteria & 3
        ext = (criteria >> 16) & 7
        minimum = criteria >> 24
        method = (None, b"GET", b"HEAD", b"POST")[(criteria >> 2) & 3]
        if not scope:
            continue
        def build(swap=False, space=b"%20"):
            # Dot segments normalize away in the path. Such unanchored
            # terms can still match in a query. Also test the path below.
            out = b"" if criteria & 16 else b"/gfw~"
            if out and any(b"/./" in t or b"../" in t for t, _, _ in parts):
                out += b"?q="
            for term, fold, dist in parts:
                if out:
                    out += space if dist == 65535 else b"~"*max(1, dist-1)
                out += term.swapcase() if swap and fold else term
            if not criteria & 32 and out.endswith((b"/.", b"/..")):
                out += b"~"
            return out
        target, varied = build(), build(True, b"%20%20")
        boundary = None
        if minimum:
            def pad(value, size):
                pad = b"x"*max(0, size-len(value.replace(b"%20", b" ")))
                if not criteria & 32:
                    return value+pad
                if criteria & 16 and pad:
                    raise ValueError("cannot pad two anchored ends")
                return b"/"+pad+value[1:]
            shortest = parts[0][0] if len(parts) == 1 and parts[0][0].startswith(b"/") else target
            boundary = pad(shortest, minimum)
            target, varied = pad(target, minimum+1), pad(varied, minimum+2)
        cases = [target, varied, target, b"/gfw~", target, target[::-1],
                 target, target, target, varied, target, target]
        if parts[-1][2] == 65535:
            # Preserve both literals while changing only the separator.
            cases.extend([build(space=b""), build(space=b"~"), build(space=b"%20~%20")])
        wrong_method = len(cases) if method else None
        negative = set()
        if method:
            negative.add(len(cases))
            cases.append(target)
        if criteria & 16:
            negative.add(len(cases))
            cases.append(b"/gfw~"+target)
        if criteria & 32:
            negative.add(len(cases))
            cases.append(target+b"~")
        if b"?q=" in target and target.startswith(b"/gfw~?q="):
            cases.append(target.replace(b"?q=", b"", 1)+b"tail")
        headers = {}
        raw_control = None
        if ext & 1 and all(b"/" not in t and b"?" not in t for t, _, _ in parts):
            # The raw line retains the old path component, http.uri removes it.
            raw_control = len(cases)
            cases.append(target+b"/../unit")
        if boundary is not None and len(boundary.replace(b"%20", b" ")) == minimum:
            negative.add(len(cases))
            cases.append(boundary)
        for field in tls["header_controls"]((criteria >> 8) & 63):
            negative.add(len(cases))
            headers[len(cases)] = field
            cases.append(target)
        for case, uri in enumerate(cases):
            client = 10000+flows % 54000
            src, dst = (tcp["WAN"], tcp["LAN"]) if scope in (1, 3) else (tcp["LAN"], tcp["WAN"])
            if case == 2:
                src = bytes((192, 0, 2, 4))
                dst = tcp["LAN"]
            if case == 4:
                src, dst = dst, src
            if case == 7:
                src, dst = tcp["WAN"], bytes((203, 0, 113, 9))
            if flows >= 54000:
                src = src[:3]+bytes([10+flows//54000])
            flows += 1
            if case == 5:
                uri = b"/gfw~"+uri.replace(b"02%", b"%20")
            if len(uri) > 8100:
                raise ValueError("fixture exceeds the native request buffer")
            ports = (client, 80)
            seq = [100000+client, 800000+client]

            def send(side, flags, data=b"", repeat=False, complete=False, final=False, back=0):
                # Preserve the sequence offset of each retransmitted segment.
                while len(data) > 1400:
                    send(side, flags, data[:1400], repeat, back=len(data)-1400)
                    data = data[1400:]
                number = len(checks)+1
                wire = tcp["frame"](number & 65535, side, ports[side], ports[1-side],
                                    seq[side]-(len(data)+back if repeat else 0),
                                    0 if flags == 2 else seq[1-side], flags, data, src, dst)
                if not repeat:
                    seq[side] += len(data)+bool(flags & 2)
                stream.write(struct.pack("<4I", 1700000000+number//1000, number % 1000*1000,
                                         len(wire), len(wire))+wire)
                # Other SIDs can match this same URI with another verb
                # or with a less restrictive address or anchor condition.
                forbidden = case in negative or case == 4 or (case == 2 and scope != 3)
                positive = case in (0, 1, 6, 8, 9, 10, 11, raw_control) or (scope == 3 and case == 2)
                ready = final if criteria & 64 else complete
                if case == 7:
                    # Other SIDs can explicitly allow an external destination.
                    positive = bool(ext & 4)
                    forbidden = not positive
                checks.append((-sid if forbidden else sid, not (complete or final), ready and positive))

            send(0, 2)
            send(1, 18)
            send(0, 16)
            verb = method or (b"HEAD" if case in (1, 9) else b"GET")
            if case == wrong_method:
                verb = b"HEAD" if verb == b"GET" else b"GET"
            data = verb+b" "+uri+b" HTTP/1.1\r\nHost: unit.invalid\r\n"+headers.get(case, b"")+b"\r\n"
            emitted = False
            if 8 <= case <= 11:
                first = 3 if case == 11 else 7
                cut = data.index(b"Host:")+int(case == 10)
                send(0, 24, data[:first])
                send(1, 16)
                emitted = case == 10 or (case == 11 and cut-first <= 1400)
                send(0, 24, data[first:cut], complete=emitted)
                send(0, 24, data[first:cut], repeat=True)
                send(1, 16)
                data = data[cut:]
            if case in (0, 6):
                cut = len(verb)+1+len(uri)//2 if case == 0 else data.index(b"Host:")
                emitted = case == 6 and cut <= 1400
                send(0, 24, data[:cut], complete=emitted)
                send(0, 24, data[:cut], repeat=True)
                send(1, 16)
                data = data[cut:]
            send(0, 24, data, complete=not emitted, final=True)
            send(1, 16)
            send(0, 20)
    if hosts is not None:
        if list(hosts) != [sid for sid, (scope, _) in rows.items() if not scope]:
            raise ValueError("Host and URI policy orders disagree")
        return tls["fixtures"](hosts, stream, "8", (checks, flows))
    return checks, flows


def verify(rows, corpus, native, eve, generated=None):
    checks, flows = corpus
    result = tls["verify"](rows, corpus, native, eve)
    if generated is not None:
        rows = generated
    positives = {sid for sid, _, exact in checks if exact}
    if not positives or positives != rows.keys():
        raise ValueError("incomplete URI or Host corpus")
    uri_count = sum(bool(scope) for scope, _ in rows.values())
    return dict(result, uri_positive=uri_count, host_positive=len(rows)-uri_count,
                method_negative=sum(bool(k & 12) for k, _ in rows.values()),
                prefix_negative=sum(bool(k & 16) for k, _ in rows.values()),
                suffix_negative=sum(bool(k & 32) for k, _ in rows.values()),
                raw_line=sum(bool(k & (1 << 16)) for k, _ in rows.values()),
                size_bound=sum(bool(k & (2 << 16)) for k, _ in rows.values()),
                external_any=sum(bool(k & (4 << 16)) for k, _ in rows.values()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rules", type=Path)
    parser.add_argument("host", type=Path)
    parser.add_argument("uri", type=Path)
    parser.add_argument("replay", type=Path)
    parser.add_argument("--suricata", default="suricata")
    parser.add_argument("--full-et", action="store_true", help="compare against all pinned rules, exit 2 for uncovered alerts")
    parser.add_argument("--corpus", nargs=2, type=Path, metavar=("HOST", "URI"),
                        help="generate the old corpus and check ALL current SIDs against it")
    args = parser.parse_args()
    hosts, _ = dns["inventory"](args.host.read_bytes(), b"GFH8")
    with args.uri.open("rb") as stream:
        magic = stream.read(4)
    old = None
    if args.corpus:
        host_image, uri_image = (p.read_bytes() for p in args.corpus)
        old_hosts, _ = dns["inventory"](host_image, b"GFH8")
        old, _ = inventory(uri_image, uri_image[:4])
        current, _ = inventory(args.uri.read_bytes(), magic)
        for former, latest in ((old_hosts, hosts), (old, current)):
            if any(latest.get(sid) != row for sid, row in former.items()):
                raise ValueError("old corpus has a changed or missing rule")
        hosts = old_hosts
    dns["run"](args.rules, args.uri, args.replay, args.suricata, proto="http", magic=magic,
               config=CONFIG, generate=lambda rows, stream: fixtures(old or rows, stream, hosts),
               verify=lambda *a: verify(*a, generated=old), full_et=args.full_et, decode=inventory, companion=args.host)
