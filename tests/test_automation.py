"""Isolated behavioral checks: never run host sysctl/systemctl or change networking."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

class Automation(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.d = Path(self.temp.name)
        self.bin = self.d / 'bin'
        self.bin.mkdir()
        self.env = dict(os.environ, PATH=str(self.bin)+':'+os.environ['PATH'])
    def tearDown(self):
        self.temp.cleanup()
    def tool(self, name, body):
        f = self.bin / name
        f.write_text('#!/bin/bash\nset -eu\n'+body+'\n')
        f.chmod(0o755)
    def optimize(self, fail=False, source=None):
        self.tool('modprobe', 'exit 1')
        self.tool('sysctl', '''if [[ "$*" == '-n net.ipv4.tcp_congestion_control' ]]; then echo cubic
elif [[ "$*" == '-n net.ipv4.tcp_available_congestion_control' ]]; then echo 'reno cubic'
elif [[ "$1" == '-n' ]]; then echo 1
else exit '''+ ('1' if fail else '0') + '\nfi')
        text = source or (ROOT/'scripts/ctunnel-kernel.sh').read_text()
        # Extract only the optimizer and its helper definitions, avoiding CLI root operations.
        text = text[:text.index('\ncase "${1:-}" in')]
        f=self.d/'optimizer.sh'
        f.write_text(text+'\ncmd_optimize\n')
        return subprocess.run(['bash', str(f)], env=dict(self.env, CT_SYSCTL=str(self.d/'sysctl.conf')),
                              capture_output=True, text=True)
    def checkpoint(self, index, rx, tx, boot='boot-a'):
        net = self.d/'sys/class/net/ct-t1-24001'
        (net/'statistics').mkdir(parents=True, exist_ok=True)
        (net/'ifindex').write_text(f'{index}\n')
        (net/'statistics/rx_bytes').write_text(f'{rx}\n')
        (net/'statistics/tx_bytes').write_text(f'{tx}\n')
        (self.d/'boot_id').write_text(boot+'\n')
        text = (ROOT/'scripts/ctunnel-kernel.sh').read_text()
        f = self.d/'checkpoint.sh'
        f.write_text(text[:text.index('\ncase "${1:-}" in')] + '\nDEV=ct-t1-24001 NAME=t1-24001 traffic_checkpoint\n')
        r = subprocess.run(['bash', str(f)], env=dict(self.env, CT_DIR=str(self.d), CT_SYSFS=str(self.d/'sys'),
                           CT_BOOT_ID=str(self.d/'boot_id')), capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return (self.d/'traffic/t1-24001').read_text().split()
    def test_traffic_checkpoint_keeps_totals_across_interfaces(self):
        self.assertEqual(self.checkpoint(5, 100, 50), ['100', '50', 'boot-a:5', '100', '50'])
        # The same interface folded twice adds only what it carried in between.
        self.assertEqual(self.checkpoint(5, 150, 70), ['150', '70', 'boot-a:5', '150', '70'])
        # A new interface (restart) starts from zero and is added in full.
        self.assertEqual(self.checkpoint(9, 10, 5), ['160', '75', 'boot-a:9', '10', '5'])
        # After a reboot the index can repeat; the boot ID tells them apart.
        self.assertEqual(self.checkpoint(9, 4, 6, boot='boot-b'), ['164', '81', 'boot-b:9', '4', '6'])
    def test_supported_congestion_fallback_and_defaults(self):
        r=self.optimize()
        self.assertEqual(r.returncode, 0, r.stderr)
        text=(self.d/'sysctl.conf').read_text()
        self.assertIn('tcp_congestion_control = cubic', text)
        self.assertIn('rmem_default = 212992', text)
        self.assertNotIn('nf_conntrack_max', text)
    def test_sysctl_failure_is_not_success(self):
        self.assertNotEqual(self.optimize(True).returncode, 0)
    def installer_version(self, launcher='bash', args=(), source='', configured=None):
        script = (ROOT/'install.sh').read_text()
        helper = script[script.index('resolve_installer_version() {'):
                        script.index('\nresolve_installer_version "$0"')]
        code = ('set -euo pipefail\ndie() { echo "$*" >&2; exit 1; }\n' + helper +
                '\nresolve_installer_version "$0" "$INSTALLER_SOURCE" "$@"\nprintf "%s\\n" "$VERSION"\n')
        env = dict(self.env, INSTALLER_SOURCE=source)
        env.pop('CTUNNEL_VERSION', None)
        if configured is not None:
            env['CTUNNEL_VERSION'] = configured
        return subprocess.run(['bash', '-c', code, launcher, *args], env=env,
                              capture_output=True, text=True)
    def test_installer_version_from_bash_c_zero_argument(self):
        for tag in ('v0.2.1', '0.2.1', 'v0.3.0-rc.1'):
            with self.subTest(tag=tag):
                result = self.installer_version(launcher=tag)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), tag if tag.startswith('v') else 'v'+tag)
    def test_installer_version_from_script_or_bash_c_positional(self):
        for launcher, source in (('/tmp/install.sh', '/tmp/install.sh'), ('--', ''), ('bash', '')):
            with self.subTest(launcher=launcher):
                result = self.installer_version(launcher, ('v0.2.1',), source, 'v0.2.2')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), 'v0.2.1')
        result = self.installer_version('v0.2.1', configured='v0.2.2')
        self.assertEqual(result.stdout.strip(), 'v0.2.1')
        self.assertEqual(self.installer_version('latest', configured='v0.2.2').stdout.strip(), 'latest')
    def test_installer_default_and_environment_version(self):
        for launcher, source in (('bash', ''), ('/bin/bash', ''), ('/tmp/v0.2.1', '/tmp/v0.2.1')):
            with self.subTest(launcher=launcher):
                result = self.installer_version(launcher, source=source)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), 'latest')
        self.assertEqual(self.installer_version(configured='0.2.1').stdout.strip(), 'v0.2.1')
    def test_installer_rejects_invalid_or_multiple_versions(self):
        for args in (('',), ('../../etc/passwd',), ('--help',), ('v0.2.1;id',), ('v0.2.1', 'v0.2.2')):
            with self.subTest(args=args):
                self.assertNotEqual(self.installer_version(args=args).returncode, 0)
        self.assertNotEqual(self.installer_version(launcher='v0.2.1/invalid').returncode, 0)
    def test_installer_apply_link_validation_and_menu_skip(self):
        script = (ROOT/'install.sh').read_text()
        helper = script[script.index('resolve_installer_version() {'):
                        script.index('\nresolve_installer_version "$0"')]
        code = ('set -euo pipefail\ndie() { echo "$*" >&2; exit 1; }\n' + helper +
                '\nresolve_installer_version "$0" "$INSTALLER_SOURCE" "$@"\nprintf "%s|%s\\n" "$VERSION" "$APPLY_LINK"\n')
        base_env = dict(self.env, INSTALLER_SOURCE='')
        base_env.pop('CTUNNEL_VERSION', None)
        base_env.pop('CTUNNEL_APPLY_LINK', None)
        # Valid forms: --apply-link <val>, --apply-link=<val>, bash -c $0 form, combined with version, and env var.
        r = subprocess.run(['bash', '-c', code, '--', '--apply-link', 'ctunnel://AbC_123-xyZ'], env=base_env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), 'latest|ctunnel://AbC_123-xyZ')
        r = subprocess.run(['bash', '-c', code, '--apply-link', 'ctunnel://AbC_123-xyZ'], env=base_env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), 'latest|ctunnel://AbC_123-xyZ')
        r = subprocess.run(['bash', '-c', code, 'bash', 'v2.0.1', '--apply-link=ctunnel://AbC_123'], env=base_env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), 'v2.0.1|ctunnel://AbC_123')
        r = subprocess.run(['bash', '-c', code, 'bash'], env=dict(base_env, CTUNNEL_APPLY_LINK='ctunnel://EnvLink_1'), capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), 'latest|ctunnel://EnvLink_1')
        # Malicious or malformed setup links must be rejected before installation.
        for bad_args in (('--apply-link',), ('--apply-link', ''), ('--apply-link', 'http://evil/x'),
                         ('--apply-link', "ctunnel://abc';id"), ('--apply-link', 'ctunnel://abc def'),
                         ('--apply-link', 'ctunnel://../etc/passwd')):
            with self.subTest(bad_args=bad_args):
                res = subprocess.run(['bash', '-c', code, 'bash', *bad_args], env=base_env, capture_output=True, text=True)
                self.assertNotEqual(res.returncode, 0)
        # Interactive menu must be skipped when APPLY_LINK is set.
        menu_fn = script[script.index('launch_menu() {'):script.index('\nlaunch_menu\n')]
        marker = self.d/'apply-menu-opened'
        r = subprocess.run(['bash', '-c', 'set -euo pipefail\n' + menu_fn + '\nlaunch_menu\n'],
                           env=dict(self.env, APPLY_LINK='ctunnel://AbC_123', WORK=str(self.d)),
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(marker.exists())
    def test_installer_offline_flags_and_bundles(self):
        import hashlib
        import tarfile
        import zipfile
        script = (ROOT/'install.sh').read_text()
        ver_fn = script[script.index('resolve_installer_version() {'):
                        script.index('\nresolve_installer_version "$0"')]
        code = ('set -euo pipefail\ndie() { echo "$*" >&2; exit 1; }\n' + ver_fn +
                '\nresolve_installer_version "$0" "$INSTALLER_SOURCE" "$@"\nprintf "%s|%s|%s\\n" "$VERSION" "$OFFLINE_PATH" "$APPLY_LINK"\n')
        base_env = dict(self.env, INSTALLER_SOURCE='')
        for k in ('CTUNNEL_VERSION', 'CTUNNEL_OFFLINE', 'CTUNNEL_APPLY_LINK'):
            base_env.pop(k, None)
        r = subprocess.run(['bash', '-c', code, '--', '--offline', '/tmp/ctunnel-offline.zip', '--apply-link', 'ctunnel://AbC_1'],
                           env=base_env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), 'latest|/tmp/ctunnel-offline.zip|ctunnel://AbC_1')
        r = subprocess.run(['bash', '-c', code, '--offline=/tmp/a.tar.gz'], env=base_env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), 'latest|/tmp/a.tar.gz|')
        for bad in (('--offline',), ('--offline', ''), ('--offline=',)):
            res = subprocess.run(['bash', '-c', code, 'bash', *bad], env=base_env, capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0)

        # Build valid offline directory, .zip, and .tar.gz bundles and verify use_offline().
        off_fn = script[script.index('verify_sha256_file() {'):script.index('\nWORK="$(mktemp -d)"')]
        bundle = self.d / 'ctunnel-offline'
        bundle.mkdir()
        assets = {'ctunnel-linux-amd64': b'bin1', 'ctunnel-engine-linux-amd64': b'bin2', 'ctunnel-kernel.sh': b'#!/bin/sh\n'}
        sums = ''.join(f"{hashlib.sha256(v).hexdigest()}  {k}\r\n" for k, v in assets.items())
        for k, v in assets.items():
            (bundle / k).write_bytes(v)
        (bundle / 'SHA256SUMS').write_bytes(sums.encode())

        zip_path = self.d / 'ctunnel-offline.zip'
        with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zf:
            for p in sorted(bundle.iterdir()):
                zf.write(p, f'ctunnel-offline/{p.name}')
        tgz_path = self.d / 'ctunnel-offline.tar.gz'
        with tarfile.open(tgz_path, 'w:gz') as tf:
            tf.add(bundle, arcname='ctunnel-offline')

        run_offline = (
            'set -euo pipefail\n'
            'die() { echo "$*" >&2; exit 1; }\n'
            'step() { :; }\nok() { :; }\n'
            'ARCH=amd64\n'
            'ASSETS=(ctunnel-linux-amd64 ctunnel-engine-linux-amd64 ctunnel-kernel.sh)\n'
            + off_fn + '\nuse_offline "$1"\n'
        )
        for src in (bundle, zip_path, tgz_path):
            work = self.d / f'work-{src.name}'
            work.mkdir()
            res = subprocess.run(['bash', '-c', run_offline, 'test', str(src)],
                                 env=dict(self.env, WORK=str(work)), capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f'{src}: {res.stderr}')
            self.assertEqual((work / 'ctunnel-linux-amd64').read_bytes(), b'bin1')

        # Corrupt bundle must be rejected before anything is installed.
        bad_zip = self.d / 'bad.zip'
        with zipfile.ZipFile(bad_zip, 'w', zipfile.ZIP_DEFLATED) as zf:
            for p in sorted(bundle.iterdir()):
                data = b'tampered' if p.name == 'ctunnel-linux-amd64' else p.read_bytes()
                zf.writestr(f'ctunnel-offline/{p.name}', data)
        work_bad = self.d / 'work-bad'
        work_bad.mkdir()
        res = subprocess.run(['bash', '-c', run_offline, 'test', str(bad_zip)],
                             env=dict(self.env, WORK=str(work_bad)), capture_output=True, text=True)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('checksum mismatch', res.stderr)

        # Older archives above omit the proxy unit. New archives must verify
        # it with the other assets before the installer writes any units.
        proxy_unit = bundle / 'ctunnel-proxy.service'
        proxy_data = b'[Service]\nExecStart=/usr/local/bin/ctunnel proxy-serve\n'
        proxy_unit.write_bytes(proxy_data)
        proxy_line = f'{hashlib.sha256(proxy_data).hexdigest()}  {proxy_unit.name}\n'
        (bundle / 'SHA256SUMS').write_bytes((sums + proxy_line).encode())
        work_proxy = self.d / 'work-proxy'
        work_proxy.mkdir()
        def verify_proxy_bundle():
            return subprocess.run(['bash', '-c', run_offline, 'test', str(bundle)],
                                  env=dict(self.env, WORK=str(work_proxy)), capture_output=True, text=True)
        valid = verify_proxy_bundle()
        self.assertEqual(valid.returncode, 0, valid.stderr)
        self.assertEqual((work_proxy / proxy_unit.name).read_bytes(), proxy_data)
        proxy_unit.write_bytes(b'changed')
        self.assertIn(f'checksum mismatch for {proxy_unit.name}', verify_proxy_bundle().stderr)
        proxy_unit.unlink()
        self.assertIn(f'missing {proxy_unit.name}', verify_proxy_bundle().stderr)
    def installer_menu(self, interactive=True, disabled=False):
        import pty
        import shlex
        script = (ROOT/'install.sh').read_text()
        helper = script[script.index('launch_menu() {'):script.index('\nlaunch_menu\n')]
        work = self.d/'menu-work'; work.mkdir()
        marker = self.d/'menu-opened'
        executable = self.d/'menu'
        executable.write_text('#!/bin/bash\nset -eu\n'
                              '[[ ! -e "$WORK" && ! -e /proc/self/fd/9 ]]\n'
                              'flock -n "$MENU_LOCK" -c true\n'
                              'echo opened > "$MENU_MARKER"\n')
        executable.chmod(0o755)
        helper = helper.replace('/usr/local/bin/ctunnel', shlex.quote(str(executable)))
        code = ('set -euo pipefail\nexec 9>"$MENU_LOCK"\nflock 9\n' + helper + '\nlaunch_menu\n')
        env = dict(self.env, WORK=str(work), MENU_MARKER=str(marker),
                   MENU_LOCK=str(self.d/'menu.lock'), CTUNNEL_NO_MENU='1' if disabled else '0')
        if interactive:
            master, slave = pty.openpty()
            try:
                process = subprocess.Popen(['bash', '-c', code], env=env, stdin=slave, stdout=slave, stderr=slave)
                process.wait(timeout=5)
                result = process.returncode
            finally:
                os.close(slave)
                os.close(master)
        else:
            result = subprocess.run(['bash', '-c', code], env=env, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=5).returncode
        return result, marker.exists(), work.exists()
    def test_installer_opens_menu_and_releases_lock_in_terminal(self):
        self.assertEqual(self.installer_menu(), (0, True, False))
    def test_installer_skips_menu_without_terminal(self):
        self.assertEqual(self.installer_menu(interactive=False), (0, False, True))
    def test_installer_menu_can_be_disabled_for_automation(self):
        self.assertEqual(self.installer_menu(disabled=True), (0, False, True))
    def test_installer_latest_pins_stable_endpoint_before_asset_downloads(self):
        import hashlib
        fixture=self.d/'release-fixture'; fixture.mkdir()
        work=self.d/'release-work'; work.mkdir()
        data=b'stable release asset'
        (fixture/'binary').write_bytes(data)
        (fixture/'SHA256SUMS').write_text(hashlib.sha256(data).hexdigest()+'  binary\n')
        self.tool('curl', '''url=''; for arg; do [[ "$arg" == https://* ]] && url="$arg"; done
printf '%s\\n' "$url" >> "$FIXTURE/urls"
if [[ "$url" == */releases/latest ]]; then
    printf '%s' 'https://github.com/CIAUB/C-Tunnel/releases/tag/v0.2.2'
else
    [[ "$url" == */releases/download/v0.2.2/* ]] || exit 1
    while [[ "$1" != -o ]]; do shift; done
    cp "$FIXTURE/${url##*/}" "$2"
fi''')
        script=(ROOT/'install.sh').read_text()
        helper=script[script.index('fetch_release() {'):script.index('\n# Go publishes')]
        code='set -euo pipefail\ndie() { echo "$*" >&2; exit 1; }\nASSETS=(binary)\n'+helper+'\nfetch_release\n'
        result=subprocess.run(['bash','-c',code], env=dict(self.env, WORK=str(work),
                              FIXTURE=str(fixture), VERSION='latest', REPO='CIAUB/C-Tunnel'),
                              capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((fixture/'urls').read_text().splitlines(), [
            'https://github.com/CIAUB/C-Tunnel/releases/latest',
            'https://github.com/CIAUB/C-Tunnel/releases/download/v0.2.2/SHA256SUMS',
            'https://github.com/CIAUB/C-Tunnel/releases/download/v0.2.2/binary'])
    def test_release_checksums_reject_duplicates_and_corruption(self):
        import hashlib
        fixture=self.d/'fixture'; fixture.mkdir()
        work=self.d/'work'; work.mkdir()
        data=b'validated asset'
        (fixture/'binary').write_bytes(data)
        checksum=hashlib.sha256(data).hexdigest()+'  binary\n'
        script=(ROOT/'install.sh').read_text()
        fn=script[script.index('fetch_release() {'):script.index('\n# use_checkout')]
        self.tool('curl', 'while [[ "$1" != -o ]]; do shift; done; cp "$FIXTURE/${2##*/}" "$2"')
        env=dict(self.env, WORK=str(work),FIXTURE=str(fixture),VERSION='v1.0',REPO='CIAUB/C-Tunnel')
        code='set -euo pipefail\ndie() { echo "$*" >&2; exit 1; }\nASSETS=(binary)\n'+fn+'\nfetch_release\n'
        for content,expected in [(checksum,0),(checksum*2,1),('0'*64+'  binary\n',1),('',1)]:
            (fixture/'SHA256SUMS').write_text(content)
            r=subprocess.run(['bash','-c',code],env=env,capture_output=True,text=True)
            self.assertEqual(r.returncode,expected,r.stderr)
    def test_offline_agent_upgrade_order_and_recovery(self):
        script = (ROOT / 'install.sh').read_text()
        unit = (ROOT / 'systemd/ctunnel-agent.service').read_text().splitlines()
        for setting in ('After=network-online.target','Wants=network-online.target',
                        'Restart=always','RestartSec=5','StartLimitIntervalSec=0','KillMode=control-group'):
            self.assertIn(setting, unit)
        self.assertLess(script.index('use_offline "$'),script.index('# Only pause the agent'))
        cleanup = script[script.index('install_stage=preflight'):script.index('# bash -c SCRIPT VERSION')]
        pause = script[script.index('# Only pause the agent'):script.index('install_stage=install-files')]
        resume = script[script.index('install_stage=reload-systemd'):script.index('install_stage=list-engines')]
        self.assertLess(script.index('# Only pause the agent'),script.index('atomic_binary "$'))
        self.assertLess(script.index('atomic_binary "$'),script.index('install_stage=reload-systemd'))
        self.tool('systemctl','echo "$*" >>"$TRACE"')
        for fail in (True,False):
            trace=self.d / 'agent.log'
            trace.write_text('')
            code='set -euo pipefail\ndie() { exit 1; }\nwarn() { :; }\n'
            code+=cleanup.replace('/usr/local/bin/ctunnel version', 'echo ctunnel 2.2.1') +pause
            code+='echo replace >>"$TRACE"\n'+('false\n' if fail else '')+resume
            res=subprocess.run(['bash','-c',code],env=dict(self.env,TRACE=str(trace)),capture_output=True,text=True)
            self.assertEqual(res.returncode, int(fail),res.stderr)
            steps=trace.read_text().splitlines()
            self.assertEqual(steps[1:4],['stop ctunnel-agent.service','replace','daemon-reload'])
            self.assertEqual(steps[4:], ['start ctunnel-agent.service'] if fail else
                             ['enable ctunnel-agent.service','restart ctunnel-agent.service'])

    def test_failed_engine_after_binary_replacement_identifies_stage_and_disk_version(self):
        script = (ROOT/'install.sh').read_text()
        cleanup = script[script.index('install_stage=preflight'):script.index('# bash -c SCRIPT VERSION')]
        restart = script[script.index('install_stage=list-engines'):script.index('failed_service=ctunnel-panel.service')]
        self.tool('ctunnel', 'echo "ctunnel 2.2.0"')
        self.tool('systemctl', 'if [[ "$1" == list-units ]]; then echo "ctunnel-engine@demo.service loaded active running"; else exit 8; fi')
        cleanup = cleanup.replace('/usr/local/bin/ctunnel version', 'ctunnel version')
        run = subprocess.run(['bash', '-c', 'set -euo pipefail\ndie() { exit 1; }\n' + cleanup + restart],
                             env=self.env, capture_output=True, text=True)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn('CTUNNEL_FAILURE restart-service 2.2.0 ctunnel-engine@demo.service', run.stderr)

    def test_atomic_replace_preserves_running_inode(self):
        src=self.d/'new'; src.write_text('new version')
        dst=self.d/'target'; dst.write_text('old version')
        script=(ROOT/'install.sh').read_text()
        fn=script[script.index('atomic_binary() {'):script.index('\natomic_binary "${WORK}')]
        with dst.open() as running:
            r=subprocess.run(['bash','-c','set -eu\ndie() { exit 1; }\n'+fn+'\natomic_binary "$1" "$2"', 'test',str(src),str(dst)],capture_output=True,text=True)
            self.assertEqual(r.returncode,0,r.stderr)
            self.assertEqual(running.read(),'old version')
        self.assertEqual(dst.read_text(),'new version')
    def bootstrap(self, requested='', arch='amd64', mode='valid'):
        import hashlib
        import io
        import json
        import tarfile
        fixture=self.d/'go-fixture'; fixture.mkdir()
        work=self.d/'go-work'; work.mkdir()
        archive=fixture/'go.tgz'
        with tarfile.open(archive, 'w:gz') as tar:
            data=b'#!/bin/sh\necho fixture-go\n'
            info=tarfile.TarInfo('go/bin/go'); info.size=len(data); info.mode=0o755
            tar.addfile(info, io.BytesIO(data))
        digest=hashlib.sha256(archive.read_bytes()).hexdigest()
        if mode == 'corrupt': digest='0'*64
        if mode == 'bad-hash': digest='not a checksum'
        releases=[]
        for version in ['1.27.3','1.26.10']:
            releases.append({'version':'go'+version,'stable':True,'files':[
                {'filename':f'go{version}.linux-{a}.tar.gz','kind':'archive','sha256':digest}
                for a in ['amd64','arm64','armv6l']]})
        (fixture/'metadata').write_text('<html>redirect</html>' if mode == 'html' else json.dumps(releases))
        self.tool('curl', '''url=''; for arg; do [[ "$arg" == https://* ]] && url="$arg"; done
printf '%s\\n' "$url" >> "$FIXTURE/urls"
while [[ "$1" != -o ]]; do shift; done
if [[ "$url" == *mode=json* ]]; then cp "$FIXTURE/metadata" "$2"; else cp "$FIXTURE/go.tgz" "$2"; fi''')
        script=(ROOT/'install.sh').read_text()
        helper=script[script.index('bootstrap_go() {'):script.index('# use_checkout lays out')]
        env=dict(self.env, WORK=str(work), FIXTURE=str(fixture), GO_VERSION=requested, ARCH=arch)
        code='set -euo pipefail\ndie() { echo "$*" >&2; exit 1; }\n'+helper+'\nbootstrap_go\ngo version\n'
        result=subprocess.run(['bash','-c',code],env=env,capture_output=True,text=True)
        return result, work, (fixture/'urls').read_text()
    def test_go_bootstrap_stable_and_architecture(self):
        result, work, urls=self.bootstrap(arch='arm64')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('fixture-go',result.stdout)
        self.assertTrue((work/'go/bin/go').is_file())
        self.assertIn('go1.27.3.linux-arm64.tar.gz', urls)
        self.assertNotIn('.sha256', urls)
    def test_go_bootstrap_armv7_uses_the_armv6l_archive(self):
        result, _, urls=self.bootstrap(arch='armv7')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('go1.27.3.linux-armv6l.tar.gz', urls)
    def test_go_bootstrap_pinned_version(self):
        result, _, urls=self.bootstrap(requested='1.26.10')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('include=all', urls)
        self.assertIn('go1.26.10.linux-amd64.tar.gz', urls)
    def test_go_bootstrap_rejects_html_metadata(self):
        result, work, urls=self.bootstrap(mode='html')
        self.assertNotEqual(result.returncode,0)
        self.assertFalse((work/'go').exists())
        self.assertNotIn('.tar.gz', urls)
    def test_go_bootstrap_rejects_invalid_hash_metadata(self):
        result, work, urls=self.bootstrap(mode='bad-hash')
        self.assertNotEqual(result.returncode,0)
        self.assertFalse((work/'go').exists())
        self.assertNotIn('.tar.gz', urls)
    def test_go_bootstrap_rejects_corrupt_archive_before_extracting(self):
        result, work, _=self.bootstrap(mode='corrupt')
        self.assertNotEqual(result.returncode,0)
        self.assertIn('Go checksum mismatch',result.stderr)
        self.assertFalse((work/'go').exists())
    def test_go_bootstrap_rejects_missing_release(self):
        result, work, urls=self.bootstrap(requested='1.0.0')
        self.assertNotEqual(result.returncode,0)
        self.assertFalse((work/'go').exists())
        self.assertNotIn('.tar.gz', urls)
    def test_wireguard_preflight_does_not_destroy_existing_interface(self):
        text=(ROOT/'scripts/ctunnel-kernel.sh').read_text()
        text=text[:text.index('\ncase "${1:-}" in')]
        marker=self.d/'deleted-interface'
        code=text+\
            '\nload_env() { KIND=wireguard; }\n'+\
            'links_down() { echo deleted > "$MARKER"; }\n'+\
            'cmd_up t1\n'
        env=dict(self.env, PATH=str(self.bin), MARKER=str(marker))
        result=subprocess.run(['/bin/bash','-c',code],env=env,capture_output=True,text=True)
        self.assertNotEqual(result.returncode,0)
        self.assertIn('wireguard-tools',result.stderr)
        self.assertFalse(marker.exists())
    def test_installer_does_not_require_wireguard_tools(self):
        text=(ROOT/'install.sh').read_text()
        start=text.index('missing=()')
        end=text.index('if [[ "${#missing[@]}"',start)
        result=subprocess.run(['/bin/bash','-c',text[start:end]+'\nprintf "%s\\n" "${missing[@]}"'],
                              env=dict(self.env,PATH=str(self.bin)),capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
        deps = result.stdout.splitlines()
        self.assertNotIn('wireguard-tools', deps)
        self.assertNotIn('python3', deps)
        self.assertIn('curl', deps)
    def watchdog_setup(self):
        (self.d/'config').mkdir()
        (self.d/'config'/'test.env').write_text('WATCH_UNIT=frpc.service\nTUNNEL_URL=http://tunnel/health\nORIGIN_URL=http://origin/health\nEXPECTED_BODY=ok\n')
        self.env.update(CT_WATCHDOG_CONFIG_DIR=str(self.d/'config'), CT_WATCHDOG_STATE_DIR=str(self.d/'state'), MOCK=str(self.d))
        self.tool('systemctl', '''if [[ "$1" == is-active ]]; then [[ ! -e "$MOCK/inactive" ]]; else echo restart >> "$MOCK/restarts"; fi''')
        self.tool('curl', '''url="${!#}"; if [[ "$url" == http://tunnel/* && -e "$MOCK/tunnel-fail" ]] || [[ "$url" == http://origin/* && -e "$MOCK/origin-fail" ]]; then exit 7; fi; echo ok''')
    def tick(self):
        r=subprocess.run(['bash',str(ROOT/'scripts/ctunnel-watchdog.sh'),'test'],env=self.env,capture_output=True,text=True)
        self.assertEqual(r.returncode,0,r.stderr)
    def test_watchdog_three_failures_and_cooldown(self):
        self.watchdog_setup(); self.tick()
        (self.d/'tunnel-fail').touch()
        self.tick(); self.tick()
        self.assertFalse((self.d/'restarts').exists())
        self.tick()
        self.assertEqual((self.d/'restarts').read_text().count('restart'),1)
        for _ in range(5): self.tick()
        self.assertEqual((self.d/'restarts').read_text().count('restart'),1)
    def test_never_healthy_origin_down_and_manual_stop_do_not_restart(self):
        self.watchdog_setup(); (self.d/'tunnel-fail').touch()
        for _ in range(4): self.tick()
        self.assertFalse((self.d/'restarts').exists())
        (self.d/'tunnel-fail').unlink(); self.tick()
        (self.d/'tunnel-fail').touch(); (self.d/'origin-fail').touch()
        for _ in range(4): self.tick()
        self.assertFalse((self.d/'restarts').exists())
        (self.d/'origin-fail').unlink(); (self.d/'inactive').touch()
        for _ in range(4): self.tick()
        self.assertFalse((self.d/'restarts').exists())

    def test_reinstall_and_upgrade_migrates_units_and_restarts_running_tunnels(self):
        import hashlib
        script = (ROOT / 'install.sh').read_text()
        cleanup = script[script.index('install_stage=preflight'):script.index('# bash -c SCRIPT VERSION')]
        offline_fn = script[script.index('verify_sha256_file() {'):script.index('\nWORK="$(mktemp -d)"')]
        apply_phase = script[script.index('# Only pause the agent'):script.index('install_stage=read-version')]

        for mode in ('offline', 'online'):
            with self.subTest(mode=mode):
                root = self.d / f'upgrade-{mode}'
                bin_dir = root / 'usr/local/bin'
                lib_dir = root / 'usr/local/lib/ctunnel'
                sysd_dir = root / 'etc/systemd/system'
                etc_dir = root / 'etc/ctunnel'
                tun_dir = etc_dir / 'tunnels'
                for p in (bin_dir, lib_dir, sysd_dir, tun_dir):
                    p.mkdir(parents=True)

                # Pre-existing legacy leaking setup on disk.
                (bin_dir / 'ctunnel').write_text('#!/bin/sh\necho ctunnel 2.2.0\n')
                (bin_dir / 'ctunnel').chmod(0o755)
                (bin_dir / 'ctunnel-engine').write_text('old-leaking-engine')
                (lib_dir / 'ctunnel-kernel').write_text('old-kernel')
                legacy_engine_env = 'Environment=GOGC=90 GOMEMLIMIT=256MiB\n' if mode == 'offline' else 'Environment=GOGC=90 GOMEMLIMIT=512MiB\n'
                (sysd_dir / 'ctunnel-engine@.service').write_text('[Service]\n' + legacy_engine_env)
                (sysd_dir / 'ctunnel-panel.service').write_text('[Service]\nEnvironment=GOGC=80 GOMEMLIMIT=192MiB\n')
                (sysd_dir / 'ctunnel-agent.service').write_text('[Service]\nExecStart=/usr/local/bin/ctunnel agent\n')
                (sysd_dir / 'ctunnel-proxy.service').write_text('[Service]\nExecStart=/usr/local/bin/ctunnel proxy-serve\n')
                state_body = '{"tunnels":[{"name":"old-atlas","method":"atlas","profile":"hyper"},{"name":"xgre-mp","method":"xgre","profile":"hyper"}]}\n'
                env_body = 'NAME="old-atlas"\nKIND="atlas"\nPROFILE="hyper"\nSECRET="keep-secret"\n'
                xgre_env_body = 'NAME="xgre-mp"\nKIND="xgre"\nDEV="ct-xgre-mp"\nROLE="kharej"\nLANES="4"\nLOCAL_IP="198.51.100.2"\nREMOTE_IP="203.0.113.2"\nTUN_LOCAL4="10.77.3.2"\nTUN_REMOTE4="10.77.3.1"\nMTU="1400"\n'
                (etc_dir / 'state.json').write_text(state_body)
                (tun_dir / 'old-atlas.env').write_text(env_body)
                (tun_dir / 'xgre-mp.env').write_text(xgre_env_body)

                # Build staged release assets directly from the real repo unit files.
                work = root / 'work'
                work.mkdir()
                unit_sources = {
                    'ctunnel@.service': ROOT / 'systemd/ctunnel@.service',
                    'ctunnel-engine@.service': ROOT / 'systemd/ctunnel-engine@.service',
                    'ctunnel-panel.service': ROOT / 'systemd/ctunnel-panel.service',
                    'ctunnel-agent.service': ROOT / 'systemd/ctunnel-agent.service',
                    'ctunnel-proxy.service': ROOT / 'pkg/localproxy/ctunnel-proxy.service',
                }
                assets_content = {
                    'ctunnel-linux-amd64': b'#!/bin/sh\necho ctunnel 2.2.1\n',
                    'ctunnel-engine-linux-amd64': b'new-fixed-engine-binary',
                    'ctunnel-kernel.sh': (ROOT / 'scripts/ctunnel-kernel.sh').read_bytes(),
                }
                for name, src in unit_sources.items():
                    assets_content[name] = src.read_bytes()

                if mode == 'offline':
                    bundle = root / 'offline-bundle'
                    bundle.mkdir()
                    sums = []
                    for name, data in assets_content.items():
                        (bundle / name).write_bytes(data)
                        sums.append(f'{hashlib.sha256(data).hexdigest()}  {name}\n')
                    (bundle / 'SHA256SUMS').write_text(''.join(sums))
                    stage_step = f'ASSETS=(ctunnel-linux-amd64 ctunnel-engine-linux-amd64 ctunnel-kernel.sh ctunnel@.service ctunnel-engine@.service ctunnel-panel.service ctunnel-agent.service)\nuse_offline "{bundle}"\n'
                else:
                    for name, data in assets_content.items():
                        (work / name).write_bytes(data)
                    stage_step = ''

                trace = root / 'systemctl.log'
                trace.write_text('')
                panel_state = 'activating' if mode == 'offline' else 'active'
                self.tool('systemctl', f'''
echo "$*" >> "$TRACE"
if [[ "$1" == is-active && "$2" == --quiet && "$3" == ctunnel-agent.service ]]; then
    exit 0
fi
if [[ "$1" == is-active && "$2" == ctunnel-panel.service ]]; then
    echo "{panel_state}"
    [[ "{panel_state}" == "active" ]] && exit 0 || exit 3
fi
if [[ "$1" == is-active && "$2" == ctunnel-proxy.service ]]; then
    echo "active"
    exit 0
fi
if [[ "$1" == list-units ]]; then
    if [[ "${{@: -1}}" == "ctunnel-engine@*.service" ]]; then
        echo "ctunnel-engine@old-atlas.service loaded active running C-Tunnel engine"
        echo "ctunnel-engine@old-wsmux.service loaded activating auto-restart C-Tunnel engine"
        echo "ctunnel-engine@stopped-tun.service loaded inactive dead C-Tunnel engine"
    elif [[ "${{@: -1}}" == "ctunnel@*.service" ]]; then
        echo "ctunnel@xgre-mp.service loaded active exited C-Tunnel kernel tunnel xgre-mp"
        echo "ctunnel@xgre-act.service loaded activating start C-Tunnel kernel tunnel xgre-act"
        echo "ctunnel@xgre-rel.service loaded reloading reload C-Tunnel kernel tunnel xgre-rel"
        echo "ctunnel@xgre-off.service loaded inactive dead C-Tunnel kernel tunnel xgre-off"
        echo "ctunnel@xgre-fail.service loaded failed failed C-Tunnel kernel tunnel xgre-fail"
        echo "ctunnel@.service loaded active exited template"
        echo ""
        echo "ctunnel-engine@wrong-prefix.service loaded active running wrong prefix"
    fi
fi
exit 0
''')
                sandbox_phase = (
                    apply_phase
                    .replace('/usr/local/bin', str(bin_dir))
                    .replace('/usr/local/lib/ctunnel', str(lib_dir))
                    .replace('/etc/systemd/system', str(sysd_dir))
                    .replace('/etc/ctunnel', str(etc_dir))
                )
                code = (
                    'set -euo pipefail\n'
                    'step() { :; }; ok() { :; }; warn() { :; }\n'
                    'die() { echo "$*" >&2; exit 1; }\n'
                    'ARCH=amd64\n'
                    + cleanup.replace('/usr/local/bin/ctunnel', f'{bin_dir}/ctunnel')
                    + 'WORK="$WORK_DIR"\n'
                    + offline_fn
                    + stage_step
                    + sandbox_phase
                )
                res = subprocess.run(['bash', '-c', code],
                                     env=dict(self.env, WORK_DIR=str(work), TRACE=str(trace)),
                                     capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr)

                # 1. Existing binaries, kernel helper & unit files migrated with Low-RAM defaults.
                self.assertEqual((bin_dir / 'ctunnel').read_bytes(), assets_content['ctunnel-linux-amd64'])
                self.assertEqual((bin_dir / 'ctunnel-engine').read_bytes(), b'new-fixed-engine-binary')
                self.assertEqual((lib_dir / 'ctunnel-kernel').read_bytes(), assets_content['ctunnel-kernel.sh'].replace(b'\r\n', b'\n'))
                engine_unit = (sysd_dir / 'ctunnel-engine@.service').read_text()
                self.assertIn('Environment=GOGC=80', engine_unit)
                self.assertIn('LimitNOFILE=1048576', engine_unit)
                self.assertNotIn('GOMEMLIMIT=256MiB', engine_unit)
                self.assertNotIn('GOMEMLIMIT=512MiB', engine_unit)
                self.assertIn('Environment=GOGC=80 GOMEMLIMIT=128MiB', (sysd_dir / 'ctunnel-panel.service').read_text())
                self.assertIn('Environment=GOGC=80 GOMEMLIMIT=96MiB', (sysd_dir / 'ctunnel-agent.service').read_text())
                self.assertIn('Environment=GOGC=80 GOMEMLIMIT=96MiB', (sysd_dir / 'ctunnel-proxy.service').read_text())

                # 2. daemon-reload happened before all restarts; running & activating services restarted.
                calls = trace.read_text().splitlines()
                reload_idx = calls.index('daemon-reload')
                self.assertLess(calls.index('stop ctunnel-agent.service'), reload_idx)
                self.assertGreater(calls.index('restart ctunnel-agent.service'), reload_idx)
                self.assertGreater(calls.index('try-restart ctunnel-engine@old-atlas.service'), reload_idx)
                self.assertGreater(calls.index('restart ctunnel-engine@old-wsmux.service'), reload_idx)
                self.assertIn('try-restart ctunnel-engine@stopped-tun.service', calls)
                self.assertNotIn('restart ctunnel-engine@stopped-tun.service', calls)
                want_panel_cmd = 'restart ctunnel-panel.service' if panel_state == 'activating' else 'try-restart ctunnel-panel.service'
                self.assertGreater(calls.index(want_panel_cmd), reload_idx)
                self.assertGreater(calls.index('try-restart ctunnel-proxy.service'), reload_idx)

                # Active/activating/reloading ctunnel@*.service kernel tunnels are restarted after daemon-reload;
                # inactive, failed, template, blank, and non-ctunnel@ entries are untouched.
                self.assertGreater(calls.index('try-restart ctunnel@xgre-mp.service'), reload_idx)
                self.assertGreater(calls.index('restart ctunnel@xgre-act.service'), reload_idx)
                self.assertGreater(calls.index('restart ctunnel@xgre-rel.service'), reload_idx)
                for ignored in (
                    'ctunnel@xgre-off.service',
                    'ctunnel@xgre-fail.service',
                    'ctunnel@.service',
                    'ctunnel-engine@wrong-prefix.service',
                ):
                    self.assertFalse(
                        any(c in (f'restart {ignored}', f'try-restart {ignored}', f'start {ignored}') for c in calls),
                        f'unexpected lifecycle call for {ignored}: {calls}',
                    )

                # 3. Existing persisted tunnel configs untouched.
                self.assertEqual((etc_dir / 'state.json').read_text(), state_body)
                self.assertEqual((tun_dir / 'old-atlas.env').read_text(), env_body)
                self.assertEqual((tun_dir / 'xgre-mp.env').read_text(), xgre_env_body)

    def test_failed_kernel_tunnel_restart_reports_failure_stage_and_unit(self):
        script = (ROOT / 'install.sh').read_text()
        cleanup = script[script.index('install_stage=preflight'):script.index('# bash -c SCRIPT VERSION')]
        kernel_restart = script[script.index('install_stage=list-kernel-tunnels'):script.index('install_stage=read-version')]
        self.tool('ctunnel', 'echo "ctunnel 2.2.1"')
        self.tool('systemctl', '''if [[ "$1" == list-units ]]; then
    echo "ctunnel@xgre-mp.service loaded active exited C-Tunnel kernel tunnel xgre-mp"
else
    exit 9
fi''')
        cleanup = cleanup.replace('/usr/local/bin/ctunnel version', 'ctunnel version')
        run = subprocess.run(['bash', '-c', 'set -euo pipefail\ndie() { exit 1; }\n' + cleanup + kernel_restart],
                             env=self.env, capture_output=True, text=True)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn('CTUNNEL_FAILURE restart-service 2.2.1 ctunnel@xgre-mp.service', run.stderr)

    def kernel_sandbox(self, initial_routes=(), iptables_fail=False):
        """Set up isolated mocked ip/sysctl/iptables helpers for ctunnel-kernel tests."""
        import json
        state_file = self.d / 'routes.json'
        log_file = self.d / 'ip.log'
        state_file.write_text(json.dumps(list(initial_routes), indent=2))
        log_file.write_text('')

        self.tool('modprobe', 'exit 0')
        self.tool('sysctl', 'exit 0')
        self.tool('tc', 'exit 0')
        self.tool('nproc', 'echo 2')
        self.tool('ping', 'exit 0')
        if iptables_fail:
            self.tool('iptables', 'if [[ "$*" == *"-S"* ]]; then exit 0; fi; exit 1')
            self.tool('ip6tables', 'if [[ "$*" == *"-S"* ]]; then exit 0; fi; exit 1')
        else:
            self.tool('iptables', 'exit 0')
            self.tool('ip6tables', 'exit 0')

        ip_mock = self.bin / 'ip'
        ip_mock.write_text(f'''#!/usr/bin/env python3
import json, os, sys

STATE = {str(state_file)!r}
LOG = {str(log_file)!r}
args = sys.argv[1:]
with open(LOG, 'a') as f:
    f.write(' '.join(args) + '\\n')

def load():
    with open(STATE) as f:
        return json.load(f)

def save(routes):
    with open(STATE, 'w') as f:
        json.dump(routes, f, indent=2)

def norm_dst(d):
    return d if '/' in d else d + '/32'

def norm_proto(p):
    return 'static' if p == '4' else p

def parse_route_spec(tokens):
    r = {{'dst': norm_dst(tokens[0]), 'table': 'main', 'proto': '', 'src': '',
         'dev': '', 'via': '', 'metric': 0, 'scope': '', 'encap': [], 'nexthops': []}}
    i = 1
    in_encap = False
    is_mp = False
    nh = None
    while i < len(tokens):
        t = tokens[i]
        if t == 'nexthop':
            if nh is not None:
                r['nexthops'].append(nh)
            nh = {{'dev': '', 'weight': 1}}
            is_mp = True
            in_encap = False
        elif t == 'encap':
            in_encap = True
            r['encap'].append('encap')
        elif t == 'dev':
            in_encap = False
            i += 1
            if is_mp:
                nh['dev'] = tokens[i]
            else:
                r['dev'] = tokens[i]
        elif t == 'weight':
            i += 1
            nh['weight'] = int(tokens[i])
        elif t == 'via':
            in_encap = False
            i += 1
            r['via'] = tokens[i]
        elif t == 'proto':
            in_encap = False
            i += 1
            r['proto'] = norm_proto(tokens[i])
        elif t == 'table':
            in_encap = False
            i += 1
            r['table'] = tokens[i]
        elif t == 'metric':
            in_encap = False
            i += 1
            r['metric'] = int(tokens[i])
        elif t == 'scope':
            in_encap = False
            i += 1
            r['scope'] = tokens[i]
        elif t == 'src':
            i += 1
            if in_encap:
                r['encap'].extend(['src', tokens[i]])
            else:
                r['src'] = tokens[i]
        elif in_encap:
            r['encap'].append(t)
        i += 1
    if nh is not None:
        r['nexthops'].append(nh)
    return r

def format_oneline(r):
    if r.get('raw'):
        return r['raw']
    parts = [r['dst'].removesuffix('/32') if r['dst'].endswith('/32') else r['dst']]
    if r.get('encap'):
        parts.extend(r['encap'])
    if r.get('via'):
        parts.extend(['via', r['via']])
    if r.get('dev'):
        parts.extend(['dev', r['dev']])
    if r.get('proto'):
        parts.extend(['proto', r['proto']])
    if r.get('scope'):
        parts.extend(['scope', r['scope']])
    if r.get('src'):
        parts.extend(['src', r['src']])
    if r.get('metric', 0):
        parts.extend(['metric', str(r['metric'])])
    line = ' '.join(parts)
    if r.get('nexthops'):
        nhs = ['nexthop dev ' + n['dev'] + ' weight ' + str(n.get('weight', 1)) for n in r['nexthops']]
        line += ' \\\\\\t' + ' \\\\\\t'.join(nhs)
    return line

if args[:2] == ['route', 'get'] or args[:3] == ['-4', 'route', 'get'] or args[:3] == ['-6', 'route', 'get']:
    print('203.0.113.1 dev eth0 src 203.0.113.10 uid 0')
    sys.exit(0)
if args[:4] == ['-o', 'route', 'show', 'table']:
    table = args[4]
    exact = None
    proto = ''
    i = 5
    while i < len(args):
        if args[i] == 'exact':
            exact = norm_dst(args[i + 1]); i += 2
        elif args[i] == 'proto':
            proto = norm_proto(args[i + 1]); i += 2
        else:
            i += 1
    for r in load():
        if r.get('table', 'main') != table:
            continue
        if exact is not None and norm_dst(r['dst']) != exact:
            continue
        if proto and norm_proto(r.get('proto', '')) != proto:
            continue
        print(format_oneline(r))
    sys.exit(0)
if args[:2] == ['route', 'replace']:
    new_r = parse_route_spec(args[2:])
    routes = [r for r in load() if not (
        r.get('table', 'main') == new_r['table']
        and norm_dst(r['dst']) == new_r['dst']
        and r.get('metric', 0) == new_r['metric']
        and norm_proto(r.get('proto', '')) == new_r['proto']
    )]
    routes.append(new_r)
    save(routes)
    sys.exit(0)
if args[:2] == ['route', 'del']:
    spec = parse_route_spec(args[2:])
    routes = load()
    kept = []
    deleted = False
    for r in routes:
        match = (
            not deleted
            and r.get('table', 'main') == spec['table']
            and norm_dst(r['dst']) == spec['dst']
            and (not spec['proto'] or norm_proto(r.get('proto', '')) == spec['proto'])
            and r.get('metric', 0) == spec['metric']
            and (not spec['src'] or r.get('src', '') == spec['src'])
            and (not spec['dev'] or r.get('dev', '') == spec['dev'])
            and (not spec['via'] or r.get('via', '') == spec['via'])
            and (not spec['nexthops'] or r.get('nexthops', []) == spec['nexthops'])
        )
        if match:
            deleted = True
        else:
            kept.append(r)
    save(kept)
    sys.exit(0 if deleted else 2)
sys.exit(0)
''')
        ip_mock.chmod(0o755)
        return state_file, log_file

    def run_kernel(self, env_vars, action):
        import json
        tunnels = self.d / 'tunnels'
        tunnels.mkdir(exist_ok=True)
        name = env_vars['NAME']
        lines = [f'{k}="{v}"' for k, v in env_vars.items()]
        (tunnels / f'{name}.env').write_text('\n'.join(lines) + '\n')
        text = (ROOT / 'scripts/ctunnel-kernel.sh').read_text()
        body = text[:text.index('\ncase "${1:-}" in')]
        runner = self.d / f'run-{name}-{action}.sh'
        runner.write_text(body + f'\ncmd_{action} "{name}"\n')
        res = subprocess.run(
            ['bash', str(runner)],
            env=dict(self.env, CT_DIR=str(self.d), CT_SYSFS=str(self.d / 'sys'),
                     CT_BOOT_ID=str(self.d / 'boot_id')),
            capture_output=True, text=True,
        )
        routes = json.loads((self.d / 'routes.json').read_text())
        calls = (self.d / 'ip.log').read_text().splitlines()
        return res, routes, calls

    def test_xgre_multipath_uses_proto_static_and_never_proto_77(self):
        self.kernel_sandbox()
        env = {
            'NAME': 'xgre1', 'DEV': 'ct-xgre1', 'KIND': 'xgre', 'ROLE': 'kharej',
            'INDEX': '3', 'PROFILE': 'hyper', 'REVERSE': '1', 'LANES': '4',
            'LOCAL_IP': '198.51.100.2', 'REMOTE_IP': '203.0.113.2',
            'TUN_LOCAL4': '10.77.3.2', 'TUN_REMOTE4': '10.77.3.1', 'MTU': '1400',
        }
        res, routes, calls = self.run_kernel(env, 'up')
        self.assertEqual(res.returncode, 0, res.stderr)
        replace_calls = [c for c in calls if c.startswith('route replace ')]
        self.assertEqual(replace_calls, [
            'route replace 10.77.3.1/32 proto static src 10.77.3.2 '
            'nexthop dev ct-xgre1 weight 1 nexthop dev ct-xgre1.1 weight 1 '
            'nexthop dev ct-xgre1.2 weight 1 nexthop dev ct-xgre1.3 weight 1'
        ])
        self.assertFalse(any('route replace' in c and 'proto 77' in c for c in calls))
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0]['proto'], 'static')
        self.assertEqual(routes[0]['src'], '10.77.3.2')
        self.assertEqual(len(routes[0]['nexthops']), 4)

        # xgre-ip with 4 lanes also installs its carrier multipath route with proto static.
        self.kernel_sandbox()
        env_ip = dict(env, NAME='xgreip1', DEV='ct-xgreip1', KIND='xgre-ip', INDEX='2',
                      TUN_LOCAL4='10.77.2.2', TUN_REMOTE4='10.77.2.1')
        res, routes, calls = self.run_kernel(env_ip, 'up')
        self.assertEqual(res.returncode, 0, res.stderr)
        replace_calls = [c for c in calls if c.startswith('route replace ')]
        self.assertEqual(replace_calls, [
            'route replace 172.30.2.1/32 proto static src 172.30.2.2 '
            'nexthop dev ct-xgreip1-x weight 1 nexthop dev ct-xgreip1-x.1 weight 1 '
            'nexthop dev ct-xgreip1-x.2 weight 1 nexthop dev ct-xgreip1-x.3 weight 1'
        ])
        self.assertFalse(any('route replace' in c and 'proto 77' in c for c in calls))
        self.assertEqual(routes[0]['proto'], 'static')

        # IPv6 outer xgre with 4 lanes still uses proto static for the inner IPv4 multipath route.
        self.kernel_sandbox()
        env_v6 = dict(env, REVERSE='0', LOCAL_IP='2001:db8::2', REMOTE_IP='2001:db8::1')
        res, routes, calls = self.run_kernel(env_v6, 'up')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(any('route replace' in c and 'proto 77' in c for c in calls))
        self.assertEqual(routes[0]['proto'], 'static')
        self.assertEqual(len(routes[0]['nexthops']), 4)

    def test_single_lane_routes_use_proto_static_and_never_proto_77(self):
        for local_ip, remote_ip, outer, limit in (
            ('198.51.100.1', '203.0.113.1', 'ip', 'ttl'),
            ('2001:db8::1', '2001:db8::2', 'ip6', 'hoplimit'),
        ):
            with self.subTest(outer=outer):
                self.kernel_sandbox()
                env = {
                    'NAME': 'budp1', 'DEV': 'ct-budp1', 'KIND': 'bareudp', 'ROLE': 'iran',
                    'INDEX': '4', 'PORT': '6635', 'LANES': '1',
                    'LOCAL_IP': local_ip, 'REMOTE_IP': remote_ip,
                    'TUN_LOCAL4': '10.77.4.1', 'TUN_REMOTE4': '10.77.4.2', 'MTU': '1400',
                }
                res, routes, calls = self.run_kernel(env, 'up')
                self.assertEqual(res.returncode, 0, res.stderr)
                replace_calls = [c for c in calls if c.startswith('route replace ')]
                self.assertEqual(replace_calls, [
                    f'route replace 10.77.4.2/32 dev ct-budp1 proto static src 10.77.4.1 '
                    f'encap {outer} id 0 dst {remote_ip} src {local_ip} {limit} 64'
                ])
                self.assertFalse(any('route replace' in c and 'proto 77' in c for c in calls))
                self.assertEqual(routes[0]['proto'], 'static')
                self.assertEqual(routes[0]['dev'], 'ct-budp1')

        # Single-lane xgre never emits proto 77 either.
        self.kernel_sandbox()
        env_single = {
            'NAME': 'xgres1', 'DEV': 'ct-xgres1', 'KIND': 'xgre', 'ROLE': 'iran',
            'INDEX': '5', 'LANES': '1', 'LOCAL_IP': '198.51.100.1', 'REMOTE_IP': '203.0.113.1',
            'TUN_LOCAL4': '10.77.5.1', 'TUN_REMOTE4': '10.77.5.2', 'MTU': '1400',
        }
        res, routes, calls = self.run_kernel(env_single, 'up')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(any('proto 77' in c and 'replace' in c for c in calls))
        self.assertEqual(routes, [])

    def test_down_cleans_only_tunnel_static_and_legacy_proto_77_routes(self):
        tunnel_static = {
            'id': 'tun-static', 'dst': '10.77.3.1/32', 'proto': 'static', 'src': '10.77.3.2',
            'nexthops': [
                {'dev': 'ct-xgre1', 'weight': 1}, {'dev': 'ct-xgre1.1', 'weight': 1},
                {'dev': 'ct-xgre1.2', 'weight': 1}, {'dev': 'ct-xgre1.3', 'weight': 1},
            ],
        }
        tunnel_legacy = {
            'id': 'tun-legacy', 'dst': '10.77.3.1/32', 'proto': '77', 'src': '10.77.3.2',
            'nexthops': [
                {'dev': 'ct-xgre1', 'weight': 1}, {'dev': 'ct-xgre1.1', 'weight': 1},
                {'dev': 'ct-xgre1.2', 'weight': 1}, {'dev': 'ct-xgre1.3', 'weight': 1},
            ],
        }
        unrelated = [
            {'id': 'host-other-dst', 'dst': '198.51.100.10/32', 'via': '203.0.113.1', 'dev': 'eth0', 'proto': 'static'},
            {'id': 'host-same-dst-eth0', 'dst': '10.77.3.1/32', 'dev': 'eth0', 'proto': 'static', 'src': '10.77.3.2'},
            {'id': 'host-diff-src', 'dst': '10.77.3.1/32', 'dev': 'ct-xgre1', 'proto': 'static', 'src': '10.77.9.9'},
            {'id': 'host-metric-100', 'dst': '10.77.3.1/32', 'dev': 'ct-xgre1', 'proto': 'static', 'src': '10.77.3.2', 'metric': 100},
            {'id': 'host-via-gw', 'dst': '10.77.3.1/32', 'via': '10.77.3.254', 'dev': 'ct-xgre1', 'proto': 'static', 'src': '10.77.3.2'},
            {'id': 'mixed-nh', 'dst': '10.77.3.1/32', 'proto': 'static', 'src': '10.77.3.2',
             'nexthops': [{'dev': 'ct-xgre1', 'weight': 1}, {'dev': 'eth0', 'weight': 1}]},
            {'id': 'other-tun-prefix', 'dst': '10.77.3.1/32', 'dev': 'ct-xgre10', 'proto': 'static', 'src': '10.77.3.2'},
            {'id': 'dot-zero-dev', 'dst': '10.77.3.1/32', 'dev': 'ct-xgre1.0', 'proto': 'static', 'src': '10.77.3.2'},
            {'id': 'host-legacy-eth0', 'dst': '10.77.3.1/32', 'dev': 'eth0', 'proto': '77'},
            {'id': 'other-table', 'dst': '10.77.3.1/32', 'table': '100', 'dev': 'ct-xgre1', 'proto': 'static', 'src': '10.77.3.2'},
        ]
        self.kernel_sandbox([tunnel_static, tunnel_legacy, *unrelated])
        env = {
            'NAME': 'xgre1', 'DEV': 'ct-xgre1', 'KIND': 'xgre', 'ROLE': 'kharej',
            'INDEX': '3', 'LANES': '2', 'LOCAL_IP': '198.51.100.2', 'REMOTE_IP': '203.0.113.2',
            'TUN_LOCAL4': '10.77.3.2', 'TUN_REMOTE4': '10.77.3.1', 'MTU': '1400',
        }
        res, routes, _ = self.run_kernel(env, 'down')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual([r['id'] for r in routes], [r['id'] for r in unrelated])

        # bareudp teardown deletes encap route without confusing encap src with route src.
        bare_route = {
            'id': 'bare-static', 'dst': '10.77.4.2/32', 'dev': 'ct-budp1', 'proto': 'static',
            'scope': 'link', 'src': '10.77.4.1',
            'encap': ['encap', 'ip', 'id', '0', 'src', '198.51.100.1', 'dst', '203.0.113.1', 'ttl', '64'],
        }
        host_keep = {'id': 'host-keep', 'dst': '10.77.4.2/32', 'dev': 'eth0', 'proto': 'static', 'src': '10.77.4.1'}
        self.kernel_sandbox([bare_route, host_keep])
        res, routes, _ = self.run_kernel(
            dict(env, NAME='budp1', DEV='ct-budp1', KIND='bareudp', ROLE='iran',
                 TUN_LOCAL4='10.77.4.1', TUN_REMOTE4='10.77.4.2', LANES='1'),
            'down',
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual([r['id'] for r in routes], ['host-keep'])

        # xgre-ip teardown removes both static and legacy proto 77 carrier routes.
        xip_static = {
            'id': 'xip-static', 'dst': '172.30.2.1/32', 'proto': 'static', 'src': '172.30.2.2',
            'nexthops': [{'dev': 'ct-xip-x', 'weight': 1}, {'dev': 'ct-xip-x.1', 'weight': 1}],
        }
        xip_legacy = {
            'id': 'xip-legacy', 'dst': '172.30.2.1/32', 'proto': '77', 'src': '172.30.2.2',
            'nexthops': [{'dev': 'ct-xip-x', 'weight': 1}, {'dev': 'ct-xip-x.1', 'weight': 1}],
        }
        xip_host = {'id': 'xip-host', 'dst': '172.30.2.1/32', 'dev': 'eth0', 'proto': 'static', 'src': '172.30.2.2'}
        self.kernel_sandbox([xip_static, xip_legacy, xip_host])
        res, routes, _ = self.run_kernel(
            dict(env, NAME='xip', DEV='ct-xip', KIND='xgre-ip', ROLE='kharej', INDEX='2',
                 TUN_LOCAL4='10.77.2.2', TUN_REMOTE4='10.77.2.1', LANES='2'),
            'down',
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual([r['id'] for r in routes], ['xip-host'])

        # Empty TUN_REMOTE4 never emits `ip route del 0.0.0.0/32`.
        self.kernel_sandbox()
        res, _, calls = self.run_kernel(
            dict(env, NAME='sit1', DEV='ct-sit1', KIND='sit', TUN_LOCAL4='', TUN_REMOTE4='', LANES='1'),
            'down',
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(any('0.0.0.0/32' in c for c in calls))

    def test_idempotent_upgrade_reup_and_error_cleanup(self):
        host_route = {'id': 'host-static', 'dst': '198.51.100.10/32', 'via': '203.0.113.1', 'dev': 'eth0', 'proto': 'static'}
        legacy_route = {
            'id': 'legacy-77', 'dst': '10.77.3.1/32', 'proto': '77', 'src': '10.77.3.2',
            'nexthops': [
                {'dev': 'ct-xgre1', 'weight': 1}, {'dev': 'ct-xgre1.1', 'weight': 1},
                {'dev': 'ct-xgre1.2', 'weight': 1}, {'dev': 'ct-xgre1.3', 'weight': 1},
            ],
        }
        self.kernel_sandbox([host_route, legacy_route])
        env = {
            'NAME': 'xgre1', 'DEV': 'ct-xgre1', 'KIND': 'xgre', 'ROLE': 'kharej',
            'INDEX': '3', 'PROFILE': 'hyper', 'REVERSE': '1', 'LANES': '4',
            'LOCAL_IP': '198.51.100.2', 'REMOTE_IP': '203.0.113.2',
            'TUN_LOCAL4': '10.77.3.2', 'TUN_REMOTE4': '10.77.3.1', 'MTU': '1400',
        }
        # First up migrates legacy proto 77 -> proto static.
        res, routes, _ = self.run_kernel(env, 'up')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual([r.get('proto') for r in routes], ['static', 'static'])
        self.assertEqual(routes[0]['id'], 'host-static')
        self.assertEqual(len(routes[1]['nexthops']), 4)

        # Second up (changing LANES 4 -> 2) is idempotent and leaves host route untouched.
        res, routes, _ = self.run_kernel(dict(env, LANES='2'), 'up')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual([r.get('proto') for r in routes], ['static', 'static'])
        self.assertEqual(routes[0]['id'], 'host-static')
        self.assertEqual(len(routes[1]['nexthops']), 2)

        # Error after route creation rolls back the tunnel's route while keeping host routes.
        self.kernel_sandbox([host_route], iptables_fail=True)
        env_budp = {
            'NAME': 'budp1', 'DEV': 'ct-budp1', 'KIND': 'bareudp', 'ROLE': 'iran',
            'INDEX': '4', 'PORT': '6635', 'LANES': '1',
            'LOCAL_IP': '198.51.100.1', 'REMOTE_IP': '203.0.113.1',
            'TUN_LOCAL4': '10.77.4.1', 'TUN_REMOTE4': '10.77.4.2', 'MTU': '1400',
        }
        res, routes, _ = self.run_kernel(env_budp, 'up')
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual([r['id'] for r in routes], ['host-static'])

    def test_kernel_tunnel_restart_migrates_legacy_proto_77_to_static(self):
        # Simulates systemd ExecStop (ctunnel-kernel down) -> ExecStart (ctunnel-kernel up)
        # triggered when install.sh restarts an active ctunnel@<name>.service unit.
        host_route = {'id': 'host-static', 'dst': '198.51.100.10/32', 'via': '203.0.113.1', 'dev': 'eth0', 'proto': 'static'}
        legacy_xgre = {
            'id': 'legacy-77', 'dst': '10.77.3.1/32', 'proto': '77', 'src': '10.77.3.2',
            'nexthops': [
                {'dev': 'ct-xgre1', 'weight': 1}, {'dev': 'ct-xgre1.1', 'weight': 1},
            ],
        }
        self.kernel_sandbox([host_route, legacy_xgre])
        env = {
            'NAME': 'xgre1', 'DEV': 'ct-xgre1', 'KIND': 'xgre', 'ROLE': 'kharej',
            'INDEX': '3', 'PROFILE': 'hyper', 'REVERSE': '1', 'LANES': '2',
            'LOCAL_IP': '198.51.100.2', 'REMOTE_IP': '203.0.113.2',
            'TUN_LOCAL4': '10.77.3.2', 'TUN_REMOTE4': '10.77.3.1', 'MTU': '1400',
        }
        res_down, routes_down, _ = self.run_kernel(env, 'down')
        self.assertEqual(res_down.returncode, 0, res_down.stderr)
        self.assertEqual([r['id'] for r in routes_down], ['host-static'])
        env_path = self.d / 'tunnels' / 'xgre1.env'
        env_before = env_path.read_text()

        res_up, routes_up, calls_up = self.run_kernel(env, 'up')
        self.assertEqual(res_up.returncode, 0, res_up.stderr)
        self.assertEqual([r.get('proto') for r in routes_up], ['static', 'static'])
        self.assertEqual(routes_up[0]['id'], 'host-static')
        self.assertEqual(routes_up[1]['dst'], '10.77.3.1/32')
        self.assertEqual(routes_up[1]['proto'], 'static')
        self.assertEqual(len(routes_up[1]['nexthops']), 2)
        self.assertFalse(any('route replace' in c and 'proto 77' in c for c in calls_up))
        self.assertEqual(env_path.read_text(), env_before)

        # Same ExecStop -> ExecStart migration for xgre-ip carrier multipath route.
        legacy_xip = {
            'id': 'legacy-xip-77', 'dst': '172.30.2.1/32', 'proto': '77', 'src': '172.30.2.2',
            'nexthops': [
                {'dev': 'ct-xip1-x', 'weight': 1}, {'dev': 'ct-xip1-x.1', 'weight': 1},
            ],
        }
        self.kernel_sandbox([host_route, legacy_xip])
        env_xip = dict(env, NAME='xip1', DEV='ct-xip1', KIND='xgre-ip', INDEX='2',
                       TUN_LOCAL4='10.77.2.2', TUN_REMOTE4='10.77.2.1')
        res_down, routes_down, _ = self.run_kernel(env_xip, 'down')
        self.assertEqual(res_down.returncode, 0, res_down.stderr)
        self.assertEqual([r['id'] for r in routes_down], ['host-static'])
        res_up, routes_up, calls_up = self.run_kernel(env_xip, 'up')
        self.assertEqual(res_up.returncode, 0, res_up.stderr)
        self.assertEqual([r.get('proto') for r in routes_up], ['static', 'static'])
        self.assertEqual(routes_up[1]['dst'], '172.30.2.1/32')
        self.assertEqual(routes_up[1]['proto'], 'static')
        self.assertFalse(any('route replace' in c and 'proto 77' in c for c in calls_up))

if __name__ == '__main__': unittest.main()
