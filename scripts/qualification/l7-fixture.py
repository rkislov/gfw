"""Generate offline examples only, no packets are sent."""
import ssl, struct, socket
def pack(fmt,*args):
    return struct.pack('!'+fmt,*args)
def checksum(data):
    data+=b'\0'*(len(data)%2)
    s=sum(x[0] for x in struct.iter_unpack('!H',data))
    while s>>16:s=(s&65535)+(s>>16)
    return 65535-s
a,b=map(socket.inet_aton,['192.0.2.2','198.51.100.10'])
f=open('samples.pcap','wb')
f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
n=0
def packet(s,d,proto,payload,reverse=False,flags=24,seq=2,ack=2):
    global n
    n+=1
    ips=b+a if reverse else a+b
    ports=pack('HH',d,s) if reverse else pack('HH',s,d)
    header=ports+(pack('IIHH',seq,ack,0x5000+flags,65535) if proto==6 else pack('H',len(payload)+8))
    body=(bytes(2) if proto==6 else b'')+payload
    pseudo=ips+pack('BBH',0,proto,len(header)+2+len(body))
    segment=header+pack('H',checksum(pseudo+header+bytes(2)+body))+body
    ip=pack('BBHHHBB',69,0,len(segment)+20,n,0,64,proto)
    data=bytes.fromhex('0200000000010200000000020800')+ip+pack('H',checksum(ip+ips))+ips+segment
    f.write(struct.pack('<IIII',1700000000,n*1000,len(data),len(data))+data)
def tcp(s,d,payload):
    packet(s,d,6,b'',False,2,1,0)
    packet(s,d,6,b'',True,18,1,2)
    packet(s,d,6,b'',False,16)
    packet(s,d,6,payload)
def hello(host):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if host is None:ctx.check_hostname=False
    out=ssl.MemoryBIO()
    tls=ctx.wrap_bio(ssl.MemoryBIO(),out,server_hostname=host)
    try:tls.do_handshake()
    except ssl.SSLWantReadError:pass
    return out.read()
tcp(50001,18080,b'GET / HTTP/1.1\r\nHost: example.org\r\n\r\n')
tcp(50002,443,b'SSH-2.0-OpenSSH_9.6\r\n')
tcp(50003,443,hello('www.youtube.com'))
tcp(50004,443,hello('www.example.org'))
tcp(50005,443,hello(None))
tcp(50006,443,b'\x08\x01\x12\x00'+bytes(range(100)))
packet(50007,53,17,pack('6H',1111,256,1,0,0,0)+b'\x07example\x03org\0'+pack('HH',1,1))
f.close()
