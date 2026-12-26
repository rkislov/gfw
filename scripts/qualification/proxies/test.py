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

    cfg['settings'] = dict(connect=4, client=50, server=45, logging=True, connections=1024)
    if engine=='nginx':
        cfg['headers']=[dict(name='safe',nosniff=True,frame='DENY')]
        cfg['limits']=[dict(name='limit',rate=200,burst=50,connections=20)]
        cfg['acls']=[dict(name='clients',type='allow',value='0.0.0.0/0')]
        cfg['frontends'][0].update(headers='safe',acl='clients',limit='limit')
        cfg['routes'].append(dict(frontend='shop', action='deny', path='/blocked',exact=True))
        cfg['settings'].update(workers=1,hide_version=True,gzip=True,cache_mib=8)
        cfg['routes'].append(dict(frontend='shop',pool='primary',path='/static/',rewrite='/cache/',cache=60))
    else:
        cfg['checks']=[dict(name='probe',type='http',path='/',status=200,rise=1,fall=2,interval=2)]
        cfg['pools'][0].update(check='probe',stick=60)
        cfg['acls']=[dict(name='blocked',type='path',value='/blocked')]
        cfg['routes'].append(dict(frontend='shop',action='deny',acl='blocked'))
    def check(proto='http', p=port):
        for path, expect in [('/', 'FIRST'), ('/img/', 'SECOND')]:
            with urlopen(Request(proto + '://' + ip + ':' + str(p) + path, headers={'Host': 'store.test'}), timeout=4, context=ssl._create_unverified_context()) as r:
                assert expect in r.read().decode()
                if engine=='nginx':
                    assert r.headers.get('X-Frame-Options')=='DENY'
        try:
            urlopen(Request(proto+'://'+ip+':'+str(p)+'/blocked',headers={'Host':'store.test'}),timeout=4,context=ssl._create_unverified_context())
            raise AssertionError("deny rule ignored")
        except HTTPError as e:
            assert e.code==403
    assert 'pool_primary' in api('preview')['text']
    print(engine, api('check')['message'], flush=True)
    stale = state['revision']
    state = api('apply')
    assert state['running'] and state['deadline']
    check()
    if engine=='nginx':
        def load(**headers):
            req=Request('http://'+ip+':'+str(port)+'/static/test',headers={'Host':'store.test',**headers})
            with urlopen(req,timeout=4) as r:
                return r.read()
        original=load()
        assert load()==original
        assert load(Authorization='Bearer example')!=original
        assert load(Cookie='user=example')!=original
        assert load()==original
        print("PASS cache, rewrite, auth and cookie bypass",flush=True)
    api('confirm', True, stale)
    state = api('confirm')
    assert not state['deadline']
    for attempt in range(20):
        if api().get('stats',{}).get('failures',0):break
        time.sleep(.1)
    else: raise AssertionError('missing access stats '+str(api().get('stats')))
    if engine=='haproxy':
        health=api().get('health',[])
        assert len(health)==2 and any(v['server']=='one' and v['status']=='UP' for v in health),health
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
