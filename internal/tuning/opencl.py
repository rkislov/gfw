"""Isolated synthetic IOC membership benchmark. Never accepts live traffic."""
import ctypes as c
import json
import sys
import time
from array import array

cl = c.CDLL("/System/Library/Frameworks/OpenCL.framework/OpenCL"
            if sys.platform == "darwin" else "libOpenCL.so.1")
P, U, L, S, I = c.c_void_p, c.c_uint, c.c_uint64, c.c_size_t, c.c_int


def call(name, *args, pointer=False):
    f = getattr(cl, "cl" + name)
    f.restype = P if pointer else I
    result = f(*args)
    if pointer and result:
        return P(result)
    if pointer or result:
        raise RuntimeError(name)
    return result


source = b"""
__kernel void lookup(__global const uint *set, __global const uint *query,
                     __global uint *hits) {
  uint i = get_global_id(0), lo = 0, hi = 65536;
  uint key = query[8*i];
  while (lo < hi) {
    uint m = (lo + hi) / 2;
    if (set[8*m] < key) lo = m + 1; else hi = m;
  }
  uint hit = lo < 65536;
  if (hit) for (uint j = 0; j < 8; j++)
    hit &= (set[8*lo+j] == query[8*i+j]);
  hits[i] = hit;
}
"""
count = U()
call("GetPlatformIDs", 0, None, c.byref(count))
platforms = (P * count.value)()
call("GetPlatformIDs", count, platforms, None)
device = P()
for platform in platforms:
    if cl.clGetDeviceIDs(P(platform), L(4), 1, c.byref(device), None) == 0:
        break
else:
    raise RuntimeError("no GPU")

name = c.create_string_buffer(256)
call("GetDeviceInfo", device, 0x102B, S(256), name, None)
ctx = call("CreateContext", None, 1, c.byref(device), None, None, None, pointer=True)
queue = call("CreateCommandQueue", ctx, device, L(0), None, pointer=True)
program = call("CreateProgramWithSource", ctx, 1, c.byref(c.c_char_p(source)), None, None, pointer=True)
call("BuildProgram", program, 1, c.byref(device), None, None, None)
kernel = call("CreateKernel", program, b"lookup", None, pointer=True)
n = 65536
table = array("I", (i * 2 + j for i in range(n) for j in range(8)))
queries = array("I", (2 * ((i * 251) % n) + j + (i % 2 if j == 7 else 0)
                     for i in range(n) for j in range(8)))
out = array("I", [0]) * n
buffers = []
for i, data in enumerate([table, queries, out]):
    buf = call("CreateBuffer", ctx, L(1), S(len(data)*4), None, None, pointer=True)
    buffers.append(buf)
    call("SetKernelArg", kernel, i, S(c.sizeof(P)), c.byref(buf))


def transfer(direction, index, data):
    call("Enqueue" + direction + "Buffer", queue, buffers[index], 1, S(0),
         S(len(data)*4), P(data.buffer_info()[0]), 0, None, None)


transfer("Write", 0, table)
for iteration in range(21):
    if iteration == 1:
        start = time.monotonic()
    transfer("Write", 1, queries)
    call("EnqueueNDRangeKernel", queue, kernel, 1, None, c.byref(S(n)), None, 0, None, None)
    transfer("Read", 2, out)
rate = int(n * 20 / (time.monotonic() - start))
if any(v != 1 - i % 2 for i, v in enumerate(out)):
    raise RuntimeError("incorrect result")
print(json.dumps({"device": name.value.decode(), "rate": rate}))
