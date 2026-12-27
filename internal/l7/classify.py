"""One private nDPI context per worker. Only the agent talks to this pipe."""
import collections
import ctypes as c
import resource
import struct
import sys

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
lib = c.CDLL("libndpi.so.4.2")
ptr, u16, u32, text = c.c_void_p, c.c_uint16, c.c_uint32, c.c_char_p

def bind(symbol, result, *args):
    fn = getattr(lib, "ndpi_" + symbol)
    fn.argtypes, fn.restype = args, result
    return fn

# The by-value result and protocol mask depend on the exact nDPI ABI.
if bind("get_api_version", u16)() != 9811:
    raise RuntimeError("unsupported nDPI ABI")

class Protocol(c.Structure):
    _fields_ = [("master", u16), ("app", u16), ("category", u32)]

size = bind("detection_get_sizeof_ndpi_flow_struct", u32)()
alloc = bind("flow_malloc", ptr, c.c_size_t)
free = bind("free_flow", None, ptr)
process = bind("detection_process_packet", Protocol, ptr, ptr, text, u16, c.c_uint64)
name = bind("get_proto_name", text, ptr, u16)
category = bind("category_get_name", text, ptr, u32)
module = bind("init_detection_module", ptr, c.c_uint64)(0)
if not module or not 0 < size < 65536:
    raise RuntimeError("nDPI initialization failed")
bind("set_protocol_detection_bitmask2", None, ptr, text)(module, b"\xff"*64)
bind("finalize_initialization", None, ptr)(module)
if sys.argv[1:] == ["catalog"]:
    import json
    count = bind("get_num_supported_protocols", u32, ptr)(module)
    get_category = bind("get_proto_category", u32, ptr, Protocol)
    apps = []
    for i in range(1, count):
        cat = get_category(module, Protocol(0, i, 0))
        apps.append({"name": name(module, i).decode(), "category": category(module, cat).decode() if cat else ""})
    print(json.dumps({"version": bind("revision", text)().decode(), "apps": apps}))
    sys.exit(0)

flows = collections.OrderedDict()
header = struct.Struct("!QQH")
out = sys.stdout.buffer
out.write(b"ready\n")
out.flush()
while True:
    raw = sys.stdin.buffer.read(header.size)
    if not raw:
        break
    key, ms, length = header.unpack(raw)
    data = sys.stdin.buffer.read(length)
    if len(data) != length:
        break
    flow = flows.pop(key, None)
    if flow is None:
        if len(flows) >= 8192:
            free(flows.popitem(last=False)[1])
        flow = alloc(size)
        if not flow:
            break
        c.memset(flow, 0, size)
    p = process(module, flow, data, length, ms)
    app = name(module, p.app) if p.app else b"Unknown"
    master = name(module, p.master) if p.master else b""
    group = category(module, p.category) if p.category else b""
    flows[key] = flow
    out.write(b"\t".join((master, app, group)) + b"\n")
    out.flush()
