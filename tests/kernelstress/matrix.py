"""Exercise actual kernel interfaces and engines in two disposable peer namespaces."""
from pathlib import Path
import json
import os
import select
import subprocess as sp
import sys
import time
here = Path(__file__).resolve().parent
repo = here.parent.parent
w = Path(os.environ['CT_MATRIX_DIR']).resolve()
mapping = Path('/proc/self/uid_map').read_text().split()
private_user = len(mapping) == 3 and mapping[0] == '0' and (mapping[1] != '0') and (mapping[2] == '1')
links = {line.split(': ')[1].split('@')[0] for line in sp.check_output(['ip', '-o', 'link'], text=True).splitlines()}
fallback = {'lo', 'gre0', 'gretap0', 'erspan0', 'sit0', 'tunl0', 'ip6tnl0', 'ip6gre0'}
if os.getpid() != 1 or not private_user or links - fallback:
    sys.exit('run using the private namespaces created by run.sh')

def run(args, **kwargs):
    return sp.run(args, check=True, timeout=60, stdout=sp.PIPE, stderr=sp.STDOUT, text=True, **kwargs).stdout
run(['mount', '--make-rprivate', '/'])
run(['mount', '-t', 'tmpfs', 'tmpfs', '/run'])
os.makedirs('/run/netns')

def ns(role, *args):
    return ['ip', 'netns', 'exec', role, *map(str, args)]
rows = (w / 'kernel-configs.tsv').read_text().splitlines()
rows.sort(key=lambda r: (not r.startswith('xgre_reverse\t'), not r.startswith('xgre_')))
unknown = set(sys.argv[1:]) - {row.split('\t', 1)[0] for row in rows}
if unknown:
    sys.exit('unknown matrix rows: ' + ', '.join(sorted(unknown)))
failure = False
for row in rows:
    key, dst, engine = row.split('\t')
    if sys.argv[1:] and key not in sys.argv[1:]:
        continue
    roles = ['iran', 'kharej']
    children = []
    try:
        for role in roles:
            run(['ip', 'netns', 'add', role])
        run(['ip', 'link', 'add', 'name', 'veth-a', 'type', 'veth', 'peer', 'name', 'veth-b'])
        for i, (role, dev) in enumerate(zip(roles, ['veth-a', 'veth-b']), 1):
            run(['ip', 'link', 'set', dev, 'netns', role])
            run(ns(role, 'sysctl', '-qw', 'net.ipv6.conf.default.accept_dad=0', 'net.ipv6.conf.all.accept_dad=0'))
            for cmd in [['link', 'set', 'lo', 'up'], ['link', 'set', dev, 'up'], ['addr', 'add', f'192.0.2.{i}/24', 'dev', dev], ['-6', 'addr', 'add', f'2001:db8::{i}/64', 'dev', dev, 'nodad']]:
                run(['ip', '-n', role, *cmd])
        for role in roles:
            folder = w / 'kc' / key / role
            run(ns(role, 'env', 'CT_DIR=' + str(folder), 'bash', repo / 'scripts/ctunnel-kernel.sh', 'up', role))
            if engine == 'true':
                log = open(folder / 'engine.log', 'w')
                children.append(sp.Popen(ns(role, w / 'matrix-engine', '-config', folder / 'tunnels' / f'{role}.env'), stdout=log, stderr=log))
                log.close()
        srv = sp.Popen(ns('kharej', sys.executable, here / 'traffic.py', 'server', dst), stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
        children.append(srv)
        if not select.select([srv.stdout], [], [], 20)[0]:
            raise RuntimeError('echo server startup timeout ' + dst)
        first = srv.stdout.readline().strip()
        if first != 'ready':
            more = srv.communicate(timeout=5)[0]
            raise RuntimeError('echo listener ' + str(srv.returncode) + ': ' + first + ' ' + more + ' ' + run(['ip', '-n', 'kharej', '-br', 'addr']))
        for delay in range(8):
            ping = sp.run(ns('iran', 'ping', '-n', '-c', '1', '-W', '1', dst), capture_output=True)
            if not ping.returncode:
                break
            time.sleep(0.2)
        if ping.returncode:
            diag = sp.run(ns('iran', 'ping', '-n', '-c', '1', '-W', '1', dst), capture_output=True, text=True)
            raise RuntimeError('data path ping failed: ' + diag.stdout.strip() + '; ' + run(['ip', '-n', 'iran', 'route', 'get', dst]) + '; ' + run(ns('kharej', 'ss', '-nt')))
        client = sp.Popen(ns('iran', sys.executable, here / 'traffic.py', 'client', dst), stdout=sp.PIPE, stderr=sp.PIPE, text=True)
        children.append(client)
        checks = {}
        for role in roles:
            env = w / 'kc' / key / role / 'tunnels' / f'{role}.env'
            checks[role] = sp.run(ns(role, w / 'matrix-fixture', 'probe', env), capture_output=True, timeout=10).returncode == 0
        out, err = client.communicate(timeout=30 + int(os.getenv('CT_MATRIX_SECONDS', '4')))
        if client.returncode:
            raise RuntimeError(err)
        measurements = json.loads(out)
        failure |= measurements['errors'] != 0 or not all(checks.values())
        print(json.dumps({'mode': key, **measurements, 'peer_checks': checks}), flush=True)
        if key == 'xgre_reverse' and os.getenv('CT_MATRIX_BROWSER') == '1':
            with open(w / 'kernel-browser.log', 'w') as log:
                result = sp.run(ns('iran', w / 'matrix-browser.test', '-test.v', '-test.run', '^TestBrowserXGREPeerTransitions$'), cwd=repo / 'pkg/webpanel', env={**os.environ, 'CTUNNEL_BROWSER_XGRE': '1', 'CTUNNEL_BROWSER_XGRE_LIVE': '1'}, stdout=log, stderr=sp.STDOUT, timeout=300)
            failure |= result.returncode != 0
            print(json.dumps({'browser': key, 'exit': result.returncode}), flush=True)
    except (OSError, ValueError, RuntimeError, sp.SubprocessError) as exc:
        failure = True
        msg = getattr(exc, 'output', '') or str(exc)
        print(json.dumps({'mode': key, 'failure': str(msg)[-450:]}), flush=True)
    finally:
        for p in children:
            if p.poll() is None:
                p.terminate()
        for p in children:
            try:
                p.wait(timeout=2)
            except sp.TimeoutExpired:
                p.kill()
                p.wait()
        for role in roles:
            sp.run(['ip', 'netns', 'del', role], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
sys.exit(int(failure))
