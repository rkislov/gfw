"""Functional NAT, nDPI, IPS and rule checks for the disconnected VPP lab."""
import ctypes
import os
import resource
import selectors
import socket
import struct
import time
from contextlib import ExitStack

ROUTED = os.getenv("GFW_LAB_LCP") == "1"
if ROUTED:
    LAN, WAN, DENY = "10.50.0.2", "10.2.0.15", "10.2.0.16"
else:
    LAN, WAN, DENY = "192.0.2.2", "198.51.100.2", "198.51.100.3"
PORTS = range(10000, 20000)
ALLOWED = {port for n, port in enumerate(PORTS) if n % 32 == 31}


def enter(ns):
    fd = os.open("/run/netns/" + ns, os.O_RDONLY)
    try:
        if hasattr(os, "setns"):
            os.setns(fd, 0)
        else:
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.setns(fd, 0) != 0:
                err = ctypes.get_errno()
                raise OSError(err, os.strerror(err))
    finally:
        os.close(fd)
    expected = {"lo", "eth0"}
    if ROUTED and ns in ("lan", "vpn"):
        expected.add("wgtest")
        if ns == "vpn":
            expected.add("outer")
    check({iface for _, iface in socket.if_nameindex()} == expected, "invalid_namespace")


def valid_source(addr, port):
    return addr == (LAN, port) if ROUTED else addr[0] == "198.51.100.10"


def bound(ip, port, kind=socket.SOCK_DGRAM):
    sock = socket.socket(socket.AF_INET, kind)
    try:
        if kind == socket.SOCK_STREAM:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        else:
            # Match rate.c's IPv4 DF setting for the DNS trace controls.
            sock.setsockopt(socket.IPPROTO_IP, getattr(socket, "IP_MTU_DISCOVER", 10), 2)
        sock.bind((ip, port))
        sock.settimeout(2)
        return sock
    except Exception:
        sock.close()
        raise


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def exchange(client_port, dest, port, request, response=None, deny_reply=False):
    enter("wan")
    with bound(dest, port) as server:
        enter("lan")
        with bound(LAN, client_port) as client:
            check(client.sendto(request, (dest, port)) == len(request), "short_send")
            if response is not None:
                payload, addr = server.recvfrom(65535)
                check(payload == request and valid_source(addr, client_port), f"invalid_request_from_{addr}")
                # Use the observed mapping, even if the NAT changed the port.
                check(server.sendto(response, addr) == len(response), "short_reply")
                if not deny_reply:
                    check(client.recvfrom(65535) == (response, (dest, port)), "invalid_reply")
            with selectors.DefaultSelector() as sel:
                sel.register(server, selectors.EVENT_READ, "wan")
                sel.register(client, selectors.EVENT_READ, "lan")
                for key, _ in sel.select(0.5):
                    raise ValueError(f"unexpected_packet_on_{key.data}")
            if response is None:
                return "request=blocked"
            reply = "blocked" if deny_reply else "ok"
            return f"request=ok source={addr[0]}:{addr[1]} reply={reply}"


def unsolicited():
    # Same reverse ACL as ips-return, but no forward state for this port.
    enter("wan")
    with bound(WAN, 9003) as server:
        enter("lan")
        with bound(LAN, 8057) as client, selectors.DefaultSelector() as sel:
            sel.register(client, selectors.EVENT_READ)
            check(server.sendto(b"no-state", (LAN, 8057)) == 8, "short_send")
            check(not sel.select(.5), "unsolicited_reply_delivered")
    return "unsolicited=blocked"


def dns(client_port, dest=WAN, deny_reply=False):
    question = b"\x05audit\x07example\x00\x00\x01\x00\x01"
    query = struct.pack("!6H", client_port, 0x0100, 1, 0, 0, 0) + question
    answer = struct.pack("!6H", client_port, 0x8180, 1, 1, 0, 0) + question
    address = "192.0.2.43" if os.getenv("GFW_LAB_INDEX") == "1" else "192.0.2.42"
    answer += struct.pack("!HHHIH4s", 0xc00c, 1, 1, 60, 4, socket.inet_aton(address))
    return exchange(client_port, dest, 53, query, None if dest == DENY else answer, deny_reply)


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        check(chunk, "premature_eof")
        data.extend(chunk)
    return data


def web(port=8060):
    request = b"GET /audit HTTP/1.1\r\nHost: audit.example\r\nConnection: close\r\n\r\n"
    host_test = os.getenv("GFW_LAB_HOST") in ("7", "8")
    if host_test:
        host = (b"WEB.audit.EXAMPLE", b"api.web.audit.example:8080",
                b"notweb.audit.example", b"WEB.audit.EXAMPLE:8080")[port-8060]
        target = b"/audit"
        if os.getenv("GFW_LAB_URI") == "1":
            target = b"/GFW-portal?mode="+(b"left%20riGht", b"left~left%20%20RIGHT", b"left%20riGht", b"leftright")[port-8060]
        # Same URI at 8060 and 8062. The GET-only rule must miss on POST.
        post = port == 8062 and os.getenv("GFW_LAB_URI") == "1"
        headers = b""
        if os.getenv("GFW_LAB_URI") == "1":
            # 8061 and 8062 both satisfy the suffix, but the client headers
            # exclude them. A value mentioning the name is not a header.
            headers = (b"", b"\r\naCCept-Language: en", b"\r\nuSeR-AgEnT: lab",
                       b"\r\nX-Test: User-Agent: lab")[port-8060]
        request = ((b"POST " if post else b"GET ")+target+b" HTTP/1.1\r\nhOsT: "+host+headers+
                   (b"\r\nContent-Length: 0" if post else b"")+b"\r\nConnection: close\r\n\r\n")
    body = b"gfw-test" * 512 if port == 8060 else bytes(range(256))*256
    if port == 8062:
        body = body[:-1]+b"\x00"  # identical prefix, clean object
    if port in (8061, 8062):
        coding = "Transfer-Encoding: chunked"
        parts = [body[k:k+2039] for k in range(0, len(body), 2039)]
        wire = b"".join(b"%X\r\n" % len(p) + p + b"\r\n" for p in parts) + b"0\r\n\r\n"
    else:
        coding = f"Content-Length: {len(body)}"
        wire = body
    response = (f"HTTP/1.1 200 OK\r\n{coding}\r\n"
                "Content-Type: application/octet-stream\r\nConnection: close\r\n\r\n").encode() + wire
    enter("wan")
    with bound(WAN, 8080, socket.SOCK_STREAM) as listener:
        listener.listen(1)
        enter("lan")
        with bound(LAN, port, socket.SOCK_STREAM) as client:
            client.connect((WAN, 8080))
            peer, addr = listener.accept()
            with peer:
                peer.settimeout(2)
                check(valid_source(addr, port), f"invalid_source_{addr}")
                parts = (request[:31], request[31:-1], request[-1:]) if host_test else (request,)
                if os.getenv("GFW_LAB_URI") == "1":
                    end = request.index(b"hOsT:")+int(port == 8061)
                    parts = ((request[:13], request[13:]) if port == 8060 else
                             (request[:13], request[13:end], request[end:]))
                for part in parts:
                    client.sendall(part)
                    check(read_exact(peer, len(part)) == part, "invalid_get")
                peer.sendall(response)
                peer.shutdown(socket.SHUT_WR)
                check(read_exact(client, len(response)) == response, "invalid_download")
                check(client.recv(1) == b"", "unexpected_response_bytes")
                client.shutdown(socket.SHUT_WR)
                check(peer.recv(1) == b"", "unexpected_request_bytes")
                return f"source={addr[0]}:{addr[1]} get=ok download={len(body)}"


def tls():
    # Only public test names, no connection to a real TLS endpoint. Wait for
    # delivery of each piece to force split headers and SNI on the data path.
    cases = (b"TLS.audit.example", b"api.tls.audit.example", b"nottls.audit.example",
             b"tls.audit.example.invalid", b"", b"tls.audit.example")
    for port, name in enumerate(cases, 8070):
        n = len(name)
        ext = struct.pack("!HHHBH", 0, n+5, n+3, 0, n)+name if n else b""
        if port == 8075:
            ext += bytes.fromhex("fe0d 0001 00")  # ECH marker, no inner name
        body = (bytes.fromhex("0303")+bytes(range(32))+bytes.fromhex("00 0002 c02f 0100")
                + struct.pack("!H", len(ext))+ext)
        msg = bytes([1])+len(body).to_bytes(3, "big")+body
        data = b"".join(struct.pack("!BHH", 22, 769, len(x))+x for x in (msg[:38], msg[38:]))
        enter("wan")
        with bound(WAN, 443, socket.SOCK_STREAM) as listener:
            listener.listen(1)
            enter("lan")
            with bound(LAN, port, socket.SOCK_STREAM) as client:
                client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                client.connect((WAN, 443))
                peer, addr = listener.accept()
                with peer:
                    peer.settimeout(2)
                    check(valid_source(addr, port), "tls_source")
                    for part in (data[:2], data[2:-4], data[-4:]):
                        client.sendall(part)
                        check(read_exact(peer, len(part)) == part, "tls_segment")
                    client.shutdown(socket.SHUT_WR)
                    check(peer.recv(1) == b"", "tls_client_fin")
                    peer.shutdown(socket.SHUT_WR)
                    check(client.recv(1) == b"", "tls_peer_fin")
    return "sessions=6 source=ok"


def rotate_profiles():
    # The disconnected container has its own VPP socket and tmpfs. First
    # try the old policy. An invalid replacement must leave the session live.
    import hashlib
    import subprocess
    from pathlib import Path
    root = Path("/run/gfw-fast")
    def command():
        return subprocess.check_output(
            ["vppctl", "-s", str(root / "cli.sock"), "gfw", "l7-rotate"],
            text=True, timeout=5).strip()

    target = root / "policy-profiles-next"
    image = target.read_bytes()
    target.write_bytes((root / "policy-profiles").read_bytes())
    try:
        check("invalid replacement, active image unchanged" in command(), "stale_policy_accepted")
    finally:
        target.write_bytes(image)
    digest = hashlib.sha256(image).hexdigest()
    prefix = f"GFW L7 rotated from=217 to=218 sha256={digest} boundary="
    result = command()
    serial = result[len(prefix):]
    check(result.startswith(prefix) and serial.isascii() and serial.isdigit()
          and 5 <= int(serial) < 2**64, "policy_rotation")
    with (root / "decision-switch").open("x") as marker:
        marker.write(serial)
    print(f"GFW L7 switch boundary={serial}", flush=True)
    print(f"GFW L7 cache old=217 rejected=1 new=218 sha256={digest}", flush=True)


def host_profiles(drain):
    # Traffic stays between the two private namespaces. No DNS resolution.
    defaults = os.getenv("GFW_LAB_L7_DEFAULTS") == "1"
    for mode in ("http", "tls"):
        names = (b"api.MaX.Ru", b"Rutube.ru", b"cdn.YaStatic.NET", b"mail.ru",
                 b"vkvideo.ru", b"notmax.ru", b"max.ru.example", b"max.ru")
        sessions = [(8100 if mode == "http" else 8110, names)]
        if os.getenv("GFW_LAB_L7_APPS"):
            sessions.append((8120 if mode == "http" else 8140, (
                b"web.telegram.org", b"www.google.com", b"www.youtube.com",
                b"web.whatsapp.com", b"discord.com", b"github.com", b"signal.org",
                b"upload.youtube.com", b"docs.google.com", b"api.github.com",
                b"notgithub.com", b"www.youtube.com")))
        if defaults:
            sessions.append((8132, (b"www.youtube.com", b"", b"example.test", b"api.max.ru"))
                            if mode == "http" else
                            (8152, (b"", b"example.test", b"api.max.ru", b"www.youtube.com")))
        for port, name in ((base+i, n) for base, group in sessions for i, n in enumerate(group)):
            # SO_RCVBUF may be clamped by the host. Drain between sessions.
            drain()
            # Full service requests and the same YouTube request split over TCP.
            segmented = port < 8120 or port in (8131, 8151)
            if mode == "http":
                header = b"hOsT: " + name + b":8444\r\n" if name and port != 8107 else b""
                data = b"GET / HTTP/1.1\r\n" + header + b"Connection: close\r\n\r\n"
                pivot = 25
            else:
                n = len(name)
                ext = struct.pack("!HHHBH", 0, n+5, n+3, 0, n)+name if name else b""
                if port in (8117, 8155):
                    ext += bytes.fromhex("fe0d 0001 00")
                body = (bytes.fromhex("0303")+bytes(range(32))+bytes.fromhex("00 0002 c02f 0100")
                        + struct.pack("!H", len(ext))+ext)
                msg = bytes([1])+len(body).to_bytes(3, "big")+body
                data = struct.pack("!BHH", 22, 769, len(msg))+msg
                pivot = 63
            enter("wan")
            with bound(WAN, 8444, socket.SOCK_STREAM) as listener:
                listener.listen(1)
                enter("lan")
                with bound(LAN, port, socket.SOCK_STREAM) as client:
                    client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    client.connect((WAN, 8444))
                    peer, addr = listener.accept()
                    with peer:
                        peer.settimeout(2)
                        check(valid_source(addr, port), "profiles_source")
                        parts = (data[:2], data[2:pivot], data[pivot:]) if segmented else (data,)
                        if port == 8132:
                            parts = (data[:28], data[28:])
                        elif port == 8134:
                            parts = (data[:3], data[3:])
                        elif port in (8135, 8154):
                            # The name arrives after the 12-frame Linux budget.
                            parts = tuple(data[i:i+1] for i in range(10)) + (data[10:],)
                        for part in parts:
                            client.sendall(part)
                            check(read_exact(peer, len(part)) == part, "profiles_segment")
                        if os.getenv("GFW_LAB_L7_CACHE") == "1":
                            # Exercise both payload directions after classification,
                            # including an unrelated Host on the same connection.
                            response = (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok" if mode == "http"
                                        else bytes.fromhex("17 03 03 00 03 11 22 33"))
                            again = (b"HEAD /again HTTP/1.1\r\nHost: example.test\r\n\r\n" if mode == "http"
                                     else bytes.fromhex("17 03 03 00 03 44 55 66"))
                            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
                            peer.sendall(response)
                            check(read_exact(client, len(response)) == response, "profile_response")
                            if port == 8142:
                                time.sleep(.2)
                                rotate_profiles()
                            client.sendall(again)
                            check(read_exact(peer, len(again)) == again, "profile_continuation")
                        client.shutdown(socket.SHUT_WR)
                        check(peer.recv(1) == b"", "profiles_client_fin")
                        peer.shutdown(socket.SHUT_WR)
                        check(client.recv(1) == b"", "profiles_peer_fin")
    return f"sessions={2*sum(len(group) for _, group in sessions)} source=ok"


def capture_tcp(is_tls=False, profiles=False):
    # Restricted to this lab's LAN namespace, only the synthetic TCP
    # exchanges. No packet socket is left open for the UDP rate trials.
    enter("vpn" if ROUTED else "lan")
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as capture:
        capture.bind(("eth0", 3))
        capture.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        capture.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_TIMESTAMPNS", 35), 1)
        packets = 0
        path = "profiles" if profiles else "tls" if is_tls else "http"
        with open(f"/tmp/gfw-{path}.pcap", "wb") as stream:
            stream.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))

            def drain():
                nonlocal packets
                while True:
                    try:
                        frame, meta, flags, _ = capture.recvmsg(65535, 128)
                    except (TimeoutError, BlockingIOError):
                        break
                    check(not flags and len(frame) >= 54 and frame[12:15] == b"\x08\x00\x45"
                          and frame[23] == 6 and packets < 2048, "unexpected_test_packet")
                    (ts,) = (data for level, kind, data in meta if level == socket.SOL_SOCKET
                             and kind == getattr(socket, "SO_TIMESTAMPNS", 35))
                    sec, ns = struct.unpack("@ll", ts)
                    stream.write(struct.pack("<IIII", sec, ns//1000, len(frame), len(frame)))
                    stream.write(frame)
                    packets += 1

            capture.setblocking(False)
            if profiles:
                result = host_profiles(drain)
            elif is_tls:
                result = tls()
            else:
                for port in range(8060, 8064):
                    web(port)
                result = "flows=4 bytes=200704"
            capture.settimeout(.1)
            drain()
        seen, lost = struct.unpack("II", capture.getsockopt(263, 6, 8))  # SOL_PACKET, PACKET_STATISTICS
        check(packets == seen and packets > 0 and not lost, f"incomplete_tcp_capture_read={packets}_seen={seen}_lost={lost}")
    return f"{result} frames={packets} capture_loss=0"


def acl():
    # Bind the denied ports too, so any leak is measured directly and never
    # triggers an ICMP port-unreachable packet or a false reverse-path hit.
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft != resource.RLIM_INFINITY and soft < len(PORTS) + 32:
        resource.setrlimit(resource.RLIMIT_NOFILE, (len(PORTS) + 32, hard))
    with ExitStack() as stack:
        sel = stack.enter_context(selectors.DefaultSelector())
        enter("wan")
        for port in PORTS:
            server = stack.enter_context(bound(WAN, port))
            server.setblocking(False)
            sel.register(server, selectors.EVENT_READ, port)
        enter("lan")
        client = stack.enter_context(bound(LAN, 8077))
        sent = bad = duplicates = send_errors = 0
        seen = set()

        def payload(port):
            return b"acl%05d" % (port - PORTS.start)

        def collect(timeout):
            nonlocal bad, duplicates
            for key, _ in sel.select(timeout):
                data, addr = key.fileobj.recvfrom(65535)
                port = key.data
                if not valid_source(addr, 8077) or data != payload(port):
                    bad += 1
                if port in seen:
                    duplicates += 1
                seen.add(port)

        start = time.monotonic()
        for first in range(PORTS.start, PORTS.stop, 4):
            # At most four datagrams per millisecond, no catch-up bursts.
            due = time.monotonic() + 0.001
            for port in range(first, first + 4):
                data = payload(port)
                try:
                    check(client.sendto(data, (WAN, port)) == len(data), "short_send")
                    sent += 1
                except OSError:
                    send_errors += 1
            collect(0)
            time.sleep(max(0, due - time.monotonic()))
        pps = round(sent / (time.monotonic() - start))
        deadline = time.monotonic() + 1
        while time.monotonic() < deadline:
            collect(max(0, deadline - time.monotonic()))
        missed, leaks = ALLOWED - seen, seen - ALLOWED
        detail = (f"sent={sent} pps={pps} delivered={len(seen)} expected={len(ALLOWED)} "
                  f"missing={len(missed)} leaked={len(leaks)} duplicates={duplicates} "
                  f"invalid={bad} send_errors={send_errors}")
        if missed or leaks:
            detail += " sample=" + ",".join(payload(i).decode() for i in sorted(missed | leaks)[:5])
        check(sent == len(PORTS) and seen == ALLOWED and not (duplicates or bad), detail)
        return detail


def main():
    interfaces = {"lo", "lanp", "wanp"}
    paths = ["/proc/self/ns/net", "/run/netns/lan", "/run/netns/wan"]
    if ROUTED:
        interfaces.update(("lcp-lanp", "lcp-wanp"))
        paths.append("/run/netns/vpn")
    if (os.getenv("GFW_AUDIT_LAB") != "isolated" or os.getenv("GFW_DIRECT_LAB") != "1"
            or os.geteuid() != 0
            or {iface for _, iface in socket.if_nameindex()} != interfaces):
        raise SystemExit("requires the isolated GFW qualification container")
    check(len({os.stat(p).st_ino for p in paths}) == len(paths), "distinct network namespaces required")
    tests = {
        "dns": lambda: dns(8044),
        "dns-deny-wan": lambda: dns(8045, DENY),
        "dns-deny-lan": lambda: dns(8053, deny_reply=True),
        "ips-request": lambda: exchange(8052, WAN, 9002, b"audit-deny"),
        "ips-return": lambda: exchange(8054, WAN, 9003, b"return-test", b"return-deny", True),
        "default-deny": lambda: exchange(8055, WAN, 9004, b"default-test"),
        "web": capture_tcp if os.getenv("GFW_LAB_HTTP_CAPTURE") == "1" else web,
        "acl": acl,
    }
    if ROUTED:
        tests["no-state"] = unsolicited
    if os.getenv("GFW_LAB_TLS") == "1":
        tests["tls"] = lambda: capture_tcp(True)
    if os.getenv("GFW_LAB_L7_HOSTS") == "1":
        tests["profiles"] = lambda: capture_tcp(profiles=True)
    failed = 0
    for name, run in tests.items():
        try:
            result = run()
            print(f"test={name} status=ok {result}", flush=True)
        except Exception as exc:
            failed += 1
            print(f"test={name} status=fail error={type(exc).__name__} {exc}", flush=True)
    print(f"tests={len(tests)} failures={failed}", flush=True)
    return int(failed != 0)


if __name__ == "__main__":
    raise SystemExit(main())
