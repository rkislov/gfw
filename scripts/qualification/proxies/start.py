"""Disposable container only. Simulate systemd socket activation and test the packaged controllers."""
import os
if os.getenv('GFW_QUALIFICATION_LAB') != '1':
    raise SystemExit('Run using run.sh in the Docker lab')

import socket, sys, pwd
engine = sys.argv[1]
name = 'gfw-' + engine
directory = '/var/lib/' + name
os.makedirs(directory + '/tls', exist_ok=True)
user = pwd.getpwnam('nobody')
os.chown(directory, user.pw_uid, user.pw_gid)
os.chown(directory + '/tls', user.pw_uid, user.pw_gid)
os.chdir(directory)
p = '/run/' + name + '.sock'
if os.path.exists(p):
    os.unlink(p)
s = socket.socket(socket.AF_UNIX)
s.bind(p)
os.chown(p, pwd.getpwnam('gfw').pw_uid, 0)
os.chmod(p, 384)
s.listen(128)
os.dup2(s.fileno(), 3)
os.set_inheritable(3, True)
os.setgroups([])
os.setgid(user.pw_gid)
os.setuid(user.pw_uid)
os.environ.update(LISTEN_PID=str(os.getpid()), LISTEN_FDS='1')
os.execv('/usr/libexec/' + name, [name, engine])
