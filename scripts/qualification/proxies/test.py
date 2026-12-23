"""Disposable container only. Simulate systemd socket activation and test the packaged controllers."""
import os
if os.getenv('GFW_QUALIFICATION_LAB') != '1':
    raise SystemExit('Run using run.sh in the Docker lab')

from urllib.request import urlopen, Request
from urllib.error import HTTPError
import json, time, socket, ssl, subprocess
from pathlib import Path
admin = 'http://127.0.0.1:19837/api/v1/proxies/'
ip = socket.gethostbyname(socket.gethostname())

def api(action='', err=False, rev=None):
    url = admin + engine + ('/' + action if action else '')
    body = json.dumps(dict(revision=rev or state['revision'], config=cfg)).encode() if action else None
    request = Request(url, data=body, headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + Path('/tmp/test-gfw/admin.token').read_text().strip()})
    try:
        with urlopen(request, timeout=25) as r:
            assert not err, action
            return json.load(r)
    except HTTPError as e:
        message = e.read().decode()
        if not err:
            raise Exception(message)
        print('expected', action, e.code, message.strip()[:102], flush=True)
        assert e.code == 422
for i, engine in enumerate(('nginx', 'haproxy')):
    state = api()
    port = 19850 + i
    cfg = dict(enabled=True, pools=[dict(name='primary', algorithm='roundrobin'), dict(name='images', algorithm='leastconn')], servers=[dict(name='one', pool='primary', address=os.environ['BACKEND'], port=8000, weight=1), dict(name='two', pool='images', address=os.environ['BACKEND'], port=8001, weight=2)], frontends=[dict(name='shop', address=ip, port=port, mode='http', pool='primary', host='store.test')], routes=[dict(frontend='shop', pool='images', path='/img/')])

    def check(proto='http', p=port):
        for path, expect in [('/', 'FIRST'), ('/img/', 'SECOND')]:
            with urlopen(Request(proto + '://' + ip + ':' + str(p) + path, headers={'Host': 'store.test'}), timeout=4, context=ssl._create_unverified_context()) as r:
                assert expect in r.read().decode()
    print(engine, api('check')['message'], flush=True)
    stale = state['revision']
    state = api('apply')
    assert state['running'] and state['deadline']
    check()
    api('confirm', True, stale)
    state = api('confirm')
    assert not state['deadline']
    cfg['frontends'][0]['port'] = 8443
    api('apply', True)
    check()
    cfg['frontends'][0].update(port=port + 10, mode='https', certificate='demo')
    api('check', True)
    check()
    d = '/var/lib/gfw-' + engine + '/tls/'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=store.test', '-keyout', d + 'key', '-out', d + 'cert', '-days', '1'], check=True, stderr=subprocess.DEVNULL)
    pem = Path(d + 'demo.pem')
    pem.write_bytes(Path(d + 'cert').read_bytes() + Path(d + 'key').read_bytes())
    os.chown(pem, 65534, 65534)
    pem.chmod(384)
    state = api('apply')
    check('https', port + 10)
    state = api('rollback')
    check()
    print(engine, 'PASS HTTP, TLS, routes, rollback', flush=True)
    if engine == 'haproxy':
        cfg['frontends'][0] = dict(name='stream', address=ip, port=port, mode='tcp', pool='primary')
        cfg['routes'] = []
        state = api('apply')
        assert b'FIRST' in urlopen('http://' + ip + ':' + str(port) + '/').read()
        state = api('rollback')
        check()
        print('TCP PASS', flush=True)
    cfg = state['config']
    cfg['enabled'] = False
    state = api('apply')
    assert not state['running']
    state = api('rollback')
    check()
    print(engine, 'PASS disable and restore', flush=True)
if os.getenv('SLOW_TEST'):

    def snapshot(name):
        with urlopen(Request(admin + name, headers={'Authorization': 'Bearer ' + Path('/tmp/test-gfw/admin.token').read_text().strip()})) as r:
            return json.load(r)
    for engine in ('nginx', 'haproxy'):
        state = snapshot(engine)
        cfg = state['config']
        cfg['enabled'] = False
        assert api('apply')['deadline']
    print('waiting for real timeout', flush=True)
    time.sleep(123)
    for engine in ('nginx', 'haproxy'):
        s = snapshot(engine)
        assert s['running'] and s['config']['enabled'] and (not s['deadline']), s
        print(engine, 'timeout PASS', flush=True)
