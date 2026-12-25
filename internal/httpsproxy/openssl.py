"""One verified upstream connection. No listening socket or key files."""
import selectors
import socket
import ssl
import sys


def main():
    mode, host = sys.argv[1:]
    if mode == "qat":
        import ctypes
        crypto = ctypes.CDLL("libcrypto.so.3")
        load = crypto.OSSL_PROVIDER_load
        load.restype = ctypes.c_void_p
        load.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        if not load(None, b"default") or not load(None, b"qatprovider"):
            return
        if crypto.EVP_set_default_properties(None, b"?provider=qatprovider") != 1:
            return
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(["http/1.1"])
    if mode == "ktls":
        context.options |= ssl.OP_ENABLE_KTLS
    local = socket.socket(fileno=3)
    peer = socket.socket(fileno=4)
    peer.settimeout(8)
    remote = context.wrap_socket(peer, server_hostname=host, suppress_ragged_eofs=False)
    if mode == "ktls":
        # TCP_ULP is set only when the kernel TLS module took the socket.
        if remote.getsockopt(socket.IPPROTO_TCP, 31, 16).rstrip(b"\0") != b"tls":
            return
    local.sendall(b"1")
    local.setblocking(False)
    remote.setblocking(False)
    poll = selectors.DefaultSelector()
    channels = [local, remote]
    pending = [bytearray(), bytearray()]
    while True:
        for i, channel in enumerate(channels):
            flags = selectors.EVENT_READ if len(pending[1-i]) < 65536 else 0
            if pending[i]:
                flags |= selectors.EVENT_WRITE
            if channel in poll.get_map():
                poll.unregister(channel)
            if flags:
                poll.register(channel, flags, i)
        ready = poll.select(0 if remote.pending() and len(pending[0]) < 65536 else 20)
        if remote.pending() and len(pending[0]) < 65536:
            ready.append((poll.get_key(remote), selectors.EVENT_READ))
        if not ready:
            return
        for key, flags in ready:
            i = key.data
            if flags & selectors.EVENT_WRITE:
                try:
                    sent = channels[i].send(pending[i])
                    del pending[i][:sent]
                except (BlockingIOError, ssl.SSLWantWriteError):
                    pass
            if flags & selectors.EVENT_READ:
                try:
                    data = channels[i].recv(16384)
                except (BlockingIOError, ssl.SSLWantReadError):
                    continue
                if not data:
                    channels[1-i].settimeout(5)
                    channels[1-i].sendall(pending[1-i])
                    return
                pending[1-i].extend(data)


main()
