#!/bin/sh
# Use a disposable Linux container with --network none, NET_ADMIN and
# SYS_ADMIN (ip netns), nft, iproute2, python3, openssl and Suricata.
# Pass the cross-built internal/server test binary as the first argument.
set -eu
[ -f /.dockerenv ] && [ "$(ip -br link show up | cut -d" " -f1)" = lo ] || exit 1
ip link set lo up
ip netns add client
ip link add lan0 type veth peer name client0
ip link set client0 netns client
ip addr add 10.77.0.1/24 dev lan0
ip link set lan0 up
ip -n client addr add 10.77.0.2/24 dev client0
ip -n client link set client0 up
ip -n client route add default via 10.77.0.1
ip netns add site
ip link add wan0 type veth peer name site0
ip link set site0 netns site
ip addr add 172.21.1.1/24 dev wan0
ip link set wan0 up
ip -n site addr add 172.21.1.2/24 dev site0
ip -n site addr add 203.0.113.1/32 dev site0
ip -n site link set site0 up
ip route add 203.0.113.0/24 via 172.21.1.2
echo '203.0.113.1 login.skip.example.org' >> /etc/hosts
mkdir -p /etc/gfw/ids
cp /etc/suricata/classification.config /etc/suricata/reference.config /etc/gfw/ids/
export SSL_CERT_FILE=/tmp/site.crt
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc -subj /CN=download.example.org \
 -addext subjectAltName=DNS:download.example.org,DNS:login.skip.example.org \
 -keyout /tmp/site.key -out "$SSL_CERT_FILE" -days 1
ip netns exec site python3 -c '
import ssl,http.server
class Site(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(self.path.encode())
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/tmp/site.crt","/tmp/site.key")
srv=http.server.HTTPServer(("203.0.113.1",443),Site)
srv.socket=ctx.wrap_socket(srv.socket,server_side=True)
srv.serve_forever()
' &
trap 'kill "$!" || true' EXIT
GFW_TEST_HTTPS_GATEWAY=1 "$1" -test.v -test.run '^TestTransparentGateway$' -test.timeout 90s
