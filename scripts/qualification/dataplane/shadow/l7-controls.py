"""Positive and negative checks of the isolated DNS comparison, in memory only."""
import subprocess
import sys


def changes(lines):
    yield "missing", lines[:-1]
    yield "extra", lines + lines[-1:]
    yield "duplicate", lines[:1] + lines[:1] + lines[2:]
    yield "order", lines[1::-1] + lines[2:]
    seq, ms, data = lines[0].split()
    for label, offset in (("side", 0), ("rule", 1), ("action", 65), ("ordinal", 66),
                          ("app", 69), ("reason", 133), ("address", 193+12),
                          ("port", 193+20)):
        sample = bytearray.fromhex(data.decode("ascii"))
        sample[offset] ^= 1
        yield label, [b" ".join((seq, ms, sample.hex().encode()))] + lines[1:]


def main():
    lines = sys.stdin.buffer.read(8193).splitlines()
    if len(lines) != 5 or any(not row or len(row) > 1024 for row in lines):
        raise SystemExit("invalid L7 control records")

    def run(rows):
        return subprocess.run(sys.argv[1:], input=b"\n".join(rows)+b"\n",
                              timeout=10, capture_output=True, check=False)

    good = run(lines)
    sys.stderr.buffer.write(good.stderr)
    if good.returncode != 0 or good.stderr.count(b"match=1\n") != 5:
        raise SystemExit("L7 controls failed")
    rejected = []
    for label, rows in changes(lines):
        result = run(rows)
        if result.returncode != 1:
            raise SystemExit(f"L7 negative control {label} returned {result.returncode}")
        rejected.append(label)
    print("L7 rejected=" + ",".join(rejected))


if __name__ == "__main__":
    main()
