"""Generate two short, synthetic Ethernet captures next to the staged policy."""
import runpy
import struct

frame = runpy.run_path("tcp-pcap.py")["frame"]
for side, name, cases in [
    (0, "fwd", [(15000, 443, 2), (15000, 2000, 2)]),
    (1, "rev", [(443, 15000, 18), (443, 15001, 18), (443, 2000, 18)]),
]:
    with open(name + ".pcap", "wb") as stream:
        stream.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i, (src, dst, flags) in enumerate(cases):
            packet = frame(1+i, side, src, dst, 500 if side else 100, 101 if side else 0, flags, b"")
            stream.write(struct.pack("<4I", 1700000900, i, len(packet), len(packet))+packet)
