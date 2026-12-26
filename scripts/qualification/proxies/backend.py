"""Disposable GFW proxy lab only."""
from http.server import HTTPServer, SimpleHTTPRequestHandler
from time import monotonic_ns
import os

class Site(SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path != '/cache/test':
            return super().do_GET()
        body = str(monotonic_ns()).encode()
        self.send_response(200)
        self.send_header('Cache-Control', 'public')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

if os.environ.get('GFW_QUALIFICATION_LAB') != '1':
    raise SystemExit('Run using run.sh in the Docker lab')
os.chdir('/tmp/a')
HTTPServer(('', 8000), Site).serve_forever()
