"""One-to-one correlation for the isolated, untranslated IPv4 UDP shadow corpus.

HeaderTrace is a correlation hint in GFW, *not* a general packet identity.
Only a closed fixture with unique IPv4 IDs and traces may use this join.
"""
import hashlib
import socket
import struct


def _packet(ip):
    if not isinstance(ip, bytes) or len(ip) < 28 or ip[0] >> 4 != 4 or ip[9] != 17:
        raise ValueError("expected an IPv4 UDP packet without Ethernet")
    offset = (ip[0] & 15) * 4
    size, ident, flags = struct.unpack_from("!HHH", ip, 2)
    if size != len(ip) or not 20 <= offset <= size - 8 or flags & ~0x4000:
        raise ValueError(f"invalid or fragmented IPv4 packet id={ident}")
    sport, dport, udp_len = struct.unpack_from("!HHH", ip, offset)
    if udp_len != size - offset:
        raise ValueError(f"UDP length mismatch id={ident}")

    # deploy/vpp/gfw_audit.c writes this tag at row offset 112. The collector
    # hashes the restored tag exactly like internal/traffic/trace.go HeaderTrace.
    tag = bytearray(16)
    tag[:2] = b"\x04\x11"
    tag[2:6] = ip[2:6]  # IPv4 total length and ID, network byte order
    if udp_len >= 20 and 53 in (sport, dport):
        tag[8:10] = ip[offset + 8:offset + 10]
        tag[10] = ip[offset + 10] & 0x80  # DNS QR
    trace = hashlib.sha256(tag).hexdigest()[:32]
    fields = (socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20]), sport, dport, size)
    return trace, ident, fields


def identify(rows, packets):
    """Return copies of ClickHouse rows, in query order, annotated with IPv4 id.

    Pass raw flow_id and integer sport, dport and size. The caller checks the
    expected egress direction, rule and action for each resulting packet ID.
    """
    pending = {}
    ids = set()
    for ip in packets:
        trace, ident, fields = _packet(ip)
        if ident in ids or trace in pending:
            raise ValueError(f"duplicate IPv4 ID or ambiguous HeaderTrace id={ident}")
        ids.add(ident)
        pending[trace] = (ident, fields)

    events = set()
    result = []
    for row in rows:
        if not isinstance(row, dict) or "id" in row:
            raise ValueError("expected an unannotated ClickHouse row")
        event = row.get("event_id")
        if not isinstance(event, str) or not event.strip() or event in events:
            raise ValueError(f"missing or duplicate event_id {event!r}")
        events.add(event)
        # appendWireFlow and appendVPPFlow keep trace at position 7, even
        # with an optional ticket or L7 decision. Never join on event order.
        flow = row.get("flow_id")
        parts = flow.split("|") if isinstance(flow, str) else []
        if len(parts) not in (7, 9, 12) or parts[6] not in pending:
            raise ValueError(f"missing, unknown or repeated HeaderTrace event={event}")
        ident, expected = pending.pop(parts[6])
        actual = tuple(row.get(k) for k in ("src", "dst", "sport", "dport", "size"))
        if actual != expected or any(type(n) is not int for n in actual[2:]):
            raise ValueError(f"packet header mismatch id={ident} event={event}")
        result.append(dict(row, id=ident))
    if pending:
        raise ValueError(f"missing {len(pending)} ClickHouse rows, including id={next(iter(pending.values()))[0]}")
    return result
