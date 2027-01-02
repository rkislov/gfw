"""Offline synthetic bidirectional UDP mixes for the isolated VPP PG lab."""
import runpy
import struct
from pathlib import Path

tcp = runpy.run_path(str(Path(__file__).with_name("tcp-pcap.py")))
checksum = tcp["checksum"]
recipes = {
    "imix": [64]*7 + [570]*4 + [1518],
    # Exact first 100 lengths in Cisco TRex scripts/exp/imix.pcap + FCS.
    "exp": ([64, 594, 1518, 64, 594, 64, 64, 594, 64, 64, 594, 64]*9)[:100],
    "trex": [64]*7 + [594]*4 + [1518],
    "emix": [64, 128, 256, 1024, 1518],
}


def udp(side, i, size):
    src, dst = tcp["LAN"], tcp["WAN"]
    sport, dport = 15000 + i % 64, 5001
    smac, dmac = tcp["LAN_MAC"], tcp["WAN_MAC"]
    if side:
        src, dst, sport, dport, smac, dmac = dst, src, dport, sport, dmac, smac
    payload = b"x" * (size - 46)
    length = len(payload) + 8
    pseudo = struct.pack("!4s4sBBH", src, dst, 0, 17, length)
    hdr = struct.pack("!HHHH", sport, dport, length, 0)
    check = checksum(pseudo + hdr + payload) or 65535
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, length+20, i+1000, 0x4000, 64, 17, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    data = hdr[:6] + struct.pack("!H", check) + payload
    frame = dmac + smac + b"\x08\x00" + ip + data
    assert len(frame) == size-4 and checksum(ip) == checksum(pseudo + data) == 0
    return frame


def pcap(name, frames):
    with open(name+".pcap", "wb") as stream:
        stream.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i, packet in enumerate(frames):
            stream.write(struct.pack("<4I", 1700000900, i, len(packet), len(packet))+packet)


def prepare():
    pcap("warm", (udp(0, i, 64) for i in range(64)))
    for side, name in enumerate(("wan", "lan")):
        acl = bytearray(Path("smoke/policy-"+name).read_bytes())
        assert acl[:8] == b"GFW1"+struct.pack("!I", 2050)
        acl[4:8] = struct.pack("!I", 2051)
        acl.extend(struct.pack("!6BH32x64s", 4, 17, 0, 0, 1, 0, 0, b"mixudp"))
        Path("mix-"+name).write_bytes(acl)
        pcap(f"deny{side}", (tcp["frame"](i, side, 15000, 2000+i, i, 0, 2, b"")
                             for i in range(2048)))
        for key, sizes in recipes.items():
            pcap(f"{key}-{side}", (udp(side, i, size) for i, size in enumerate(sizes*(16 if key == "exp" else 64))))


if __name__ == "__main__":
    prepare()
