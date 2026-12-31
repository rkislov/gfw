"""Reconcile one isolated TCP/UDP run. No rows are returned on a discrepancy.

An IPv4 identification value must be unique across both directions of the
run. The caller has already checked each output against the original bytes.
An EVE alert alone does not establish a block; the action and the absence
of an output must both agree. This module does not send anything to a DB.
"""
import base64
import binascii
from ipaddress import IPv4Address
import re
import struct


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _integer(value, lo, hi, name):
    _require(type(value) is int and lo <= value <= hi, f"invalid {name}: {value!r}")
    return value


def _id(value):
    return _integer(value, 0, 65535, "IPv4 ID")


def _hits(values, pid):
    _require(isinstance(values, list) and len(values) <= 64, f"invalid SID list for {pid}")
    for sid in values:
        _integer(sid, 1, 0xffffffff, f"SID for {pid}")
    _require(len(values) == len(set(values)), f"duplicate SID for {pid}")
    return values


def _index(records, label):
    result = {}
    for record in records:
        _require(isinstance(record, dict), f"invalid {label} record")
        pid = _id(record.get("id"))
        _require(pid not in result, f"duplicate {label} ID {pid}")
        result[pid] = record
    return result


def _frame(event):
    encoded = event.get("packet")
    _require(isinstance(encoded, str), "missing EVE packet")
    try:
        frame = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error) as e:
        raise ValueError("invalid EVE packet base64") from e
    info = event.get("packet_info", {})
    _require(isinstance(info, dict) and type(info.get("linktype", 1)) is int
             and info.get("linktype", 1) == 1 and
             len(frame) >= 42 and frame[12:14] == b"\x08\x00", "expected Ethernet IPv4")
    ip = frame[14:]
    ihl = (ip[0] & 15) * 4
    size, pid, flags = struct.unpack_from("!HHH", ip, 2)
    _require(ip[0] >> 4 == 4 and ihl >= 20 and ihl + 8 <= size <= len(ip) <= max(size, 46)
             and not (flags & 0xbfff) and ip[9] in (6, 17), f"invalid IPv4 TCP/UDP packet {pid}")
    sport, dport = struct.unpack_from("!HH", ip, ihl)
    if ip[9] == 6:
        _require(size - ihl >= 20 and 20 <= (ip[ihl+12] >> 4)*4 <= size - ihl,
                 f"invalid TCP header length for {pid}")
    else:
        _require(struct.unpack_from("!H", ip, ihl+4)[0] == size - ihl, f"invalid UDP length for {pid}")
    src, dst = str(IPv4Address(ip[12:16])), str(IPv4Address(ip[16:20]))
    meta = dict(src_ip=src, dest_ip=dst, src_port=sport, dest_port=dport, proto="TCP" if ip[9] == 6 else "UDP")
    for key, value in meta.items():
        if ip[9] == 6 or key in event:
            _require(type(event.get(key)) is type(value) and event[key] == value,
                     f"EVE {key} mismatch for {pid}")
    return pid, (src, dst, sport, dport, size), ip[:size]


def reconcile(packets, rows, observed, alerts, egress, policy, *, original_ips=None):
    """Return one ClickHouse JSONEachRow object per input packet in input order.

    Optional packet.drop_sids lists the blocking subset of packet.hits. Omit
    it for all-drop rules, set it to [] for notification-only signatures.
    Pass all original IPv4 bytes without Ethernet or padding in original_ips.
    TCP alerts require the exact input segment including its sequence and
    payload, even when the signature spans multiple segments.
    """
    _require(isinstance(policy, str) and re.fullmatch(r"[0-9a-fA-F]{64}", policy),
             "expected SHA256 of GFS1 or GFS2")
    source = _index(packets, "input")
    _require(source, "empty run")
    originals = {}
    if original_ips is not None:
        for ip in original_ips:
            _require(isinstance(ip, bytes) and len(ip) >= 28 and ip[0] >> 4 == 4,
                     "expected original IPv4 bytes")
            size, pid = struct.unpack_from("!HH", ip, 2)
            _require(pid in source and pid not in originals and len(ip) == size == source[pid].get("size"),
                     f"invalid original IPv4 packet {pid}")
            originals[pid] = ip
        _require(originals.keys() == source.keys(), "incomplete original IPv4 packet set")
    acl = _index(rows, "ClickHouse")
    shadow = _index(observed, "shadow")
    _require(acl.keys() == source.keys(), "ClickHouse packet IDs differ from input")
    inspected = {pid for pid, p in source.items() if p.get("action") == "egress"}
    _require(shadow.keys() == inspected, "missing or extra shadow observations")
    outputs = set()
    for pid in egress:
        _id(pid)
        _require(pid in inspected and pid not in outputs, f"unexpected or duplicate output {pid}")
        outputs.add(pid)

    fingerprints = {}
    decisions = {}
    fields = ("src", "dst", "sport", "dport", "size")
    for event in alerts:
        _require(isinstance(event, dict) and isinstance(event.get("event_type"), str)
                 and event["event_type"], "malformed EVE record")
        if event["event_type"] != "alert":
            _require("alert" not in event, "unexpected EVE alert envelope")
            continue
        pid, five, raw = _frame(event)
        _require(pid in inspected, f"unexpected IPS alert for {pid}")
        if original_ips is not None or raw[9] == 6:
            _require(originals.get(pid) == raw, f"EVE IPv4 bytes differ from input for {pid}")
        _require(five == tuple(source[pid].get(k) for k in fields), f"IPS tuple mismatch for {pid}")
        _require(fingerprints.setdefault(pid, raw) == raw, f"conflicting IPS packets for {pid}")
        alert = event.get("alert")
        _require(isinstance(alert, dict), f"invalid alert for {pid}")
        sid = _integer(alert.get("signature_id"), 1, 0xffffffff, f"EVE SID for {pid}")
        action = alert.get("action")
        _require(action in ("blocked", "allowed"), f"unknown IPS action for {pid}")
        verdicts = decisions.setdefault(pid, {})
        _require(sid not in verdicts, f"duplicate alert for {pid} SID {sid}")
        verdicts[sid] = action

    result = []
    event_ids = set()
    for pid, p in source.items():
        row = acl[pid]
        event_id = row.get("event_id")
        _require(isinstance(event_id, str) and event_id.strip() and event_id not in event_ids,
                 f"missing or duplicate event_id for {pid}")
        event_ids.add(event_id)
        _require(p.get("direction") in ("wan", "lan") and p.get("action") in ("drop", "egress")
                 and isinstance(p.get("rule"), str) and p["rule"].strip(), f"bad ACL for {pid}")
        for key in ("src", "dst"):
            _require(isinstance(p.get(key), str) and str(IPv4Address(p[key])) == p[key],
                     f"bad {key} for {pid}")
        for key in ("sport", "dport", "size"):
            _integer(p.get(key), 28 if key == "size" else 0, 65535, f"{key} for {pid}")
        for key in fields + ("direction", "rule", "action"):
            _require(type(row.get(key)) is type(p[key]) and row[key] == p[key],
                     f"ClickHouse {key} mismatch for {pid}")

        hits = _hits(p.get("hits"), pid)
        drops = set(_hits(p.get("drop_sids", hits), pid))
        _require(drops.issubset(hits), f"unexpected drop_sids for {pid}")
        forwarded = pid in outputs
        ips = decisions.get(pid, {})
        if pid not in inspected:
            _require(not hits, f"ACL drop {pid} cannot have shadow matches")
            action, reason = "not_inspected", "acl_drop"
        else:
            obs = shadow[pid]
            _require(obs.get("direction") == p["direction"] and
                     _hits(obs.get("hits"), pid) == hits and obs.get("would_drop") is bool(drops),
                     f"shadow decision mismatch for {pid}")
            # A matching disposition alone must not hide a missed SID.
            blocked = {sid for sid, value in ips.items() if value == "blocked"}
            allowed = ips.keys() - blocked
            _require(allowed == set(hits) - drops and blocked == drops,
                     f"IPS decision mismatch for {pid}")
            _require(forwarded != bool(blocked), f"egress mismatch for {pid}")
            action = "blocked" if blocked else "allowed"
            reason = "ips_block" if blocked else "ips_alert" if allowed else "pass"

        result.append(dict(event_id=event_id, packet_id=pid, direction=p["direction"],
                           policy=policy, acl_rule=row["rule"], acl_action=row["action"],
                           shadow_hits=list(hits), ips_hits=[sid for sid in hits if sid in ips],
                           ips_action=action, forwarded=forwarded, reason=reason))
    return result
