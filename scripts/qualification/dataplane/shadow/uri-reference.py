"""Compare HTTP URI and Host alerts offline in a private network namespace."""
import argparse
from pathlib import Path
import runpy
import struct

tls = runpy.run_path(str(Path(__file__).with_name("tls-reference.py")))
tcp, dns = tls["tcp"], tls["dns"]
CONFIG = tls["CONFIG"].replace("tls:", "http:").replace(
    "default-rule-path:", '    HTTP_SERVERS: "$HOME_NET"\ndefault-rule-path:')


STREAM = 1 << 40
REPLY = 1 << 41


class Terms(list):
    condition = None
    setter = None

    def __eq__(self, other):
        return (self.condition == getattr(other, "condition", None) and self.setter == getattr(other, "setter", None)
                and super().__eq__(other))

    def __ne__(self, other):
        return not self == other


def read_condition(image, pos, sid, scope, parts):
    within, n = struct.unpack_from("!HB", image, pos)
    pos += 3
    if (scope & (1 << 16) or parts[-1][2] == 65535 or n > 64
            or within and (len(parts) != 2 or not scope & 32 or not parts[-1][2]
                           or not len(parts[-1][0]) <= within <= 8192)):
        raise ValueError("invalid suffix conditions")
    word, hosts = image[pos:pos+n], []
    pos += n
    count, = struct.unpack_from("!B", image, pos)
    pos += 1
    if count > 8 or word and not word.isalnum():
        raise ValueError("invalid header predicate")
    for _ in range(count):
        size = image[pos]
        host = image[pos+1:pos+1+size]
        if not 1 <= size <= 253 or any(c not in b"abcdefghijklmnopqrstuvwxyz0123456789.-" for c in host):
            raise ValueError("invalid host exclusion")
        hosts.append(host)
        pos += 1+size
    size, = struct.unpack_from("!I", image, pos)
    pos += 4
    dfa = image[pos:pos+size]
    magic, ids, states, cols, key = struct.unpack_from("!4sIIII", dfa)
    if (magic != b"GFR1" or ids != 1 or key != sid or not 1 <= cols <= 256
            or not 2 <= states <= 4096 or len(dfa) != size or size != 276+states*(16+2*cols)
            or max(dfa[20:276]) >= cols):
        raise ValueError("invalid suffix program")
    accepting = False
    for state in range(states):
        accept, final, *edges = struct.unpack_from(f"!QQ{cols}H", dfa, 276+state*(16+2*cols))
        if accept or final > bool(state) or not min(edges) or max(edges) >= states:
            raise ValueError("invalid suffix transition")
        accepting |= bool(final)
    if not accepting:
        raise ValueError("suffix has no final state")
    parts.condition = within, word, hosts, dfa
    return pos+size


def suffix_example(dfa):
    # Find a shortest printable witness without embedding a SID or pattern.
    cols, = struct.unpack_from("!I", dfa, 12)
    todo, seen = [(0, b"")], {0}
    for state, prefix in todo:
        row = 276+state*(16+2*cols)
        if struct.unpack_from("!Q", dfa, row+8)[0] and prefix.startswith(b"/"):
            return prefix
        for c in (range(33, 127) if prefix else b"/"):
            if c in b'%+#\\':
                continue
            edge, = struct.unpack_from("!H", dfa, row+16+2*dfa[20+c])
            if edge not in seen:
                seen.add(edge)
                todo.append((edge, prefix+bytes([c])))
    raise ValueError("no printable origin-form suffix")


def inventory(image, magic):
    ident, count, skipped, home, bits = struct.unpack_from("!4sII4sI", image)
    streams = bits & 65535
    readers = (bits >> 16) & 255
    writers, active = set(), set()
    if readers > 64 or ident != b"GFUD" and (readers or bool(streams) != (ident == b"GFUC")):
        raise ValueError("unexpected stream count")
    if ident not in (b"GFU8", b"GFU9", b"GFUA", b"GFUB", b"GFUC", b"GFUD") or ident != magic or not 1 <= count <= 65536 or home != dns["HOME"] or bits != (24 << 24) | (readers << 16) | streams:
        raise ValueError("expected GFU8, GFU9, GFUA, GFUB, GFUC or GFUD for the reference network")
    rows, pos = {}, 20
    for _ in range(count):
        scope, sid = struct.unpack_from("!BI", image, pos)
        pos += 5
        if (not sid or sid in rows or scope > {b"GFU8": 2, b"GFU9": 127, b"GFUA": 255, b"GFUB": 255, b"GFUC": 255, b"GFUD": 255}[ident]
                or scope and not scope & 3):
            raise ValueError("ambiguous SID or scope")
        parts = Terms()
        compound = setter = False
        if scope:
            if image[pos] == 32:
                size, fold = struct.unpack_from("!BB", image, pos+1)
                word = image[pos+3:pos+3+size]
                if (not streams or scope > 3 or not size or fold > 1 or len(word) != size
                        or any(b < 32 or b > 126 or b in (34, 92, 124) for b in word)):
                    raise ValueError("invalid TCP literal")
                streams -= 1
                rows[sid] = scope | STREAM, [(word, fold, 0)]
                pos += 3+size
                continue
            if image[pos] == 33:
                bit, code, fold, size = struct.unpack_from("!BHBB", image, pos+1)
                word = image[pos+6:pos+6+size]
                if (not readers or scope > 3 or bit >= 64 or not 200 <= code <= 599 or fold > 1
                        or fold and not size or len(word) != size or size > 128 or any(c < 32 or c > 126 for c in word)):
                    raise ValueError("invalid response predicate")
                rows[sid] = scope | REPLY, (bit, code, fold, word)
                active.add(bit)
                readers -= 1
                pos += 6+size
                continue
            setter = image[pos] & 16
            if setter and ident != b"GFUD" or image[pos] & 32:
                raise ValueError("invalid flowbit marker")
            n, compound = image[pos] & 15, image[pos] & 128
            if image[pos] & 192 and ident not in (b"GFUB", b"GFUC", b"GFUD"):
                raise ValueError("unexpected GFUB flag")
            if image[pos] & 64:
                if scope & 3 != 2:
                    raise ValueError("invalid local client scope")
                scope |= 8 << 16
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
        if compound:
            pos = read_condition(image, pos, sid, scope, parts)
        if setter:
            bit, kind, size = struct.unpack_from("!BBB", image, pos)
            word = image[pos+3:pos+3+size]
            if (bit >= 64 or kind > 2 or bool(kind) != bool(size) or size > 128 or len(word) != size
                    or any(c < 33 or c > 126 for c in word) or scope & (1 << 16)):
                raise ValueError("invalid flowbit setter")
            parts.setter = bit, kind, word
            writers.add(bit)
            pos += 3+size
        rows[sid] = scope, parts
    if readers or not active <= writers or bool(writers) != (ident == b"GFUD"):
        raise ValueError("incomplete flowbit dependencies")
    if streams or pos != len(image) or not any(scope and not scope & (STREAM | REPLY) for scope, _ in rows.values()):
        raise ValueError("trailing bytes or no URI rules")
    return rows, skipped


def stream_fixtures(sid, scope, term, stream, checks, flows):
    # Literal bytes stay in a private PCAP. Exercise header segmentation,
    # retransmission, wrong port and both address directions independently.
    word, fold, _ = term
    start = b"GET /unit HTTP/1.1\r\nHost: unit.invalid\r\nX-Lab: "
    tail = b"\r\n\r\n"
    for case in range(8):
        src, dst = (tcp["LAN"], tcp["WAN"]) if scope == 2 else (tcp["WAN"], tcp["LAN"])
        if case == 3:
            src, dst = dst, src
        if case == 4:
            src, dst = bytes((192, 0, 2, 4)), tcp["LAN"]
        ports = (10000+flows % 54000, 8081 if case == 5 else 8080 if case == 1 else 80)
        flows += 1
        seq = [100000+flows, 800000+flows]
        literal = word.swapcase() if case in (1, 2) else word
        accepted = case not in (3, 5) and (case != 4 or scope == 3) and (literal == word or fold)
        if case == 7:
            literal += b" "+word

        def send(side, flags, data=b"", repeat=False, match=False):
            number = len(checks)+1
            wire = tcp["frame"](number & 65535, side, ports[side], ports[1-side],
                                seq[side]-(len(data) if repeat else 0),
                                0 if flags == 2 else seq[1-side], flags, data, src, dst)
            if not repeat:
                seq[side] += len(data)+bool(flags & 2)
            stream.write(struct.pack("<4I", 1700000000+number//1000, number % 1000*1000,
                                     len(wire), len(wire))+wire)
            checks.append((sid if match else -sid, not bool(data), bool(match)))

        send(0, 2)
        send(1, 18)
        send(0, 16)
        if case in (0, 1, 2):
            cut = len(word)//2
            send(0, 24, start+literal[:cut])
            send(1, 16)
            send(0, 24, literal[cut:], match=accepted)
            send(0, 24, literal[cut:], repeat=True, match=accepted)
            send(1, 16)
            send(0, 24, tail, match=accepted)
        else:
            send(0, 24, start+literal+tail, match=accepted)
        send(1, 16)
        if case == 6:
            send(1, 24, word)
            send(0, 16)
        send(0, 20)
    return flows


def fixtures(rows, stream, hosts=None):
    # No sockets. Only inert labels and the rule's literal terms in an
    # ephemeral offline capture between documentation addresses.
    stream.write(dns["PCAP"])
    checks, flows = [], 0
    for sid, (criteria, parts) in rows.items():
        scope = criteria & 3
        ext = (criteria >> 16) & 15
        minimum = criteria >> 24
        method = (None, b"GET", b"HEAD", b"POST")[(criteria >> 2) & 3]
        if not scope or criteria & REPLY:
            continue
        if criteria & STREAM:
            flows = stream_fixtures(sid, scope, parts[0], stream, checks, flows)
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
        condition = getattr(parts, "condition", None)
        setter = getattr(parts, "setter", None)
        need_headers = bool(criteria & 64 or setter and setter[1])
        if condition:
            within, word, exclusions, dfa = condition
            need_headers |= bool(word or exclusions)
            example = suffix_example(dfa)
            target += b"~"+example
            varied += b"~"+example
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
        headers, names, required = {}, {}, set()
        if condition:
            negative.add(len(cases))
            cases.append(target+b"~")
            if within:
                # Single path component, upper window boundary, overrun,
                # repeated slash, wrong case and an unrelated query tail.
                for path in (b"/a.exe", b"/Abc1.exe", b"/Abcd1.exe", b"/prefix/a.exe",
                             b"/prefix/abcde.exe", b"/a.Exe", b"/a.exe?"):
                    cases.append(path)
            for host in exclusions:
                negative.add(len(cases))
                names[len(cases)] = b"demo"+host.upper()+b":8080"
                cases.append(target)
                required.add(len(cases))
                names[len(cases)] = b"demo"+host+b".invalid"
                cases.append(target)
            if word:
                for key in (b"X-Test", b"Cookie", b"Set-Cookie", b"X-"+word):
                    if key == b"X-Test":
                        negative.add(len(cases))
                    headers[len(cases)] = key+b": "+word+b"\r\n"
                    cases.append(target)
                required.add(len(cases))
                headers[len(cases)] = b"X-Test: "+word.swapcase()+b"\r\n"
                cases.append(target)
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
        replies = {}
        if setter:
            bit, kind, extra = setter
            for rid, (flags, spec) in rows.items():
                if not flags & REPLY or spec[0] != bit:
                    continue
                _, code, fold, word = spec
                for variation in range(5 if word else 4):
                    body = b"unit-"+(word.swapcase() if fold else word)+b"-end"
                    status = code if variation != 2 else (404 if code != 404 else 403)
                    if variation == 4:
                        body = b"unrelated"
                    header = (f"HTTP/1.1 {status} Lab\r\nContent-Length: {len(body)}\r\n"
                              "Content-Type: text/plain\r\n\r\n").encode()
                    replies[len(cases)] = (rid, header, body, variation, len(word))
                    if variation == 3:
                        negative.add(len(cases))
                        cases.append(b"/unrelated")
                    else:
                        required.add(len(cases))
                        cases.append(target)
            if kind:
                negative.add(len(cases))
                if kind == 1:
                    names[len(cases)] = b"demo"+extra.upper()+b":8080"
                else:
                    for case in range(len(cases)):
                        headers[case] = headers.get(case, b"")+b"Cookie: "+extra.swapcase()+b"yes\r\n"
                    headers[len(cases)] = b"X-Note: "+extra+b"\r\n"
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
                local = scope == 3 or bool(ext & 8)
                forbidden = case in negative or case == 4 or (case == 2 and not local)
                positive = case in (0, 1, 6, 8, 9, 10, 11, raw_control) or (local and case == 2)
                positive |= case in required
                ready = final if need_headers else complete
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
            data = verb+b" "+uri+b" HTTP/1.1\r\nHost: "+names.get(case, b"unit.invalid")+b"\r\n"+headers.get(case, b"")+b"\r\n"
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
            if case in replies:
                rid, header, body, variant, width = replies[case]
                expect = rid if variant < 2 else -rid
                slices = [header+body]
                if variant == 1:
                    # First header byte follows an already split status line.
                    edge = header.index(b"\r\n")+2
                    cut = 5+width//2
                    slices = [header[:10], header[10:edge], header[edge:], body[:cut], body[cut:]]
                for i, block in enumerate(slices):
                    send(1, 24, block)
                    anchor = not variant or i == (4 if width else 2)
                    checks[-1] = (expect, False, expect > 0 and anchor)
                    if variant == 1:
                        send(1, 24, block, repeat=True)
                        checks[-1] = (-rid, False, False)
                    send(0, 16)
            send(0, 20)
    if hosts is not None:
        if list(hosts) != [sid for sid, (scope, _) in rows.items() if not scope]:
            raise ValueError("Host and URI policy orders disagree")
        return tls["fixtures"](hosts, stream, "8", (checks, flows))
    return checks, flows


def verify(rows, corpus, native, eve, generated=None):
    checks, flows = corpus
    raw_sids = {sid for sid, (scope, _) in rows.items() if scope & STREAM}
    result = tls["verify"](rows, corpus, native, eve, early_stream_sids=raw_sids)
    if generated is not None:
        rows = generated
    positives = {sid for sid, _, exact in checks if exact}
    if not positives or positives != rows.keys():
        raise ValueError("incomplete URI or Host corpus")
    raw_count = sum(bool(scope & STREAM) for scope, _ in rows.values())
    reply_count = sum(bool(scope & REPLY) for scope, _ in rows.values())
    uri_count = sum(bool(scope) for scope, _ in rows.values())-raw_count-reply_count
    return dict(result, uri_positive=uri_count, stream_positive=raw_count, host_positive=len(rows)-uri_count-raw_count-reply_count,
                reader_positive=reply_count, setter_positive=sum(bool(getattr(p, "setter", None)) for _, p in rows.values()),
                method_negative=sum(bool(k & 12) for k, _ in rows.values()),
                prefix_negative=sum(bool(k & 16) for k, _ in rows.values()),
                suffix_negative=sum(bool(k & 32) for k, _ in rows.values()),
                suffix_programs=sum(bool(getattr(p, "condition", None)) for _, p in rows.values()),
                raw_line=sum(bool(k & (1 << 16)) for k, _ in rows.values()),
                size_bound=sum(bool(k & (2 << 16)) for k, _ in rows.values()),
                home_any=sum(bool(k & (8 << 16)) for k, _ in rows.values()),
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
    parser.add_argument("--fixed-window", action="store_true", help="pin the TCP inspection window for boundary tests")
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
    if magic in (b"GFUC", b"GFUD"):
        CONFIG = CONFIG.split("vars:", 1)[0]+dns["ET_VARS"]+"default-rule-path:"+CONFIG.split("default-rule-path:", 1)[1]
    if args.fixed_window:
        CONFIG = CONFIG.replace("depth: 1mb", "depth: 1mb\n    randomize-chunk-size: no\n    toserver-chunk-size: 2560")
    dns["run"](args.rules, args.uri, args.replay, args.suricata, proto="http", magic=magic,
               config=CONFIG, generate=lambda rows, stream: fixtures(old or rows, stream, hosts),
               verify=lambda *a: verify(*a, generated=old), full_et=args.full_et, decode=inventory, companion=args.host,
               protocol_for=lambda rule: b"tcp" if rule[0] & STREAM else b"http")
