#!/usr/bin/env python3
"""Real rsync EOF/retry regression using a private loopback daemon and proxy.
Build helper: go test -c -o wingui.test.exe ./pkg/wingui
Windows: python verify-rsync-resume.py C:\\cygwin64\\bin\\rsync.exe .\\wingui.test.exe
Linux: python3 verify-rsync-resume.py /usr/bin/rsync ./wingui.test.exe
No SSH or business hosts. The proxy closes sockets after 2 MiB of file traffic.
"""
import hashlib
import json
import os
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time


def digest(path):
    with open(path, 'rb') as stream:
        return hashlib.sha256(stream.read()).hexdigest()


def rsync_path(path):
    if os.name == 'nt':
        return '/cygdrive/' + path[0].lower() + path[2:].replace('\\', '/')
    return path


class CutProxy:
    def __init__(self, port, upload):
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(1)
        self.listener.settimeout(15)
        self.port = self.listener.getsockname()[1]
        self.upstream_port = port
        self.upload = upload
        self.bytes = 0
        self.error = None
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        try:
            with self.listener:
                client, _ = self.listener.accept()
            with client, socket.create_connection(('127.0.0.1', self.upstream_port), timeout=10) as server:
                sockets = [client, server]
                counted = client if self.upload else server
                while self.bytes < 2 * 1024 * 1024:
                    ready, _, _ = select.select(sockets, [], [], 15)
                    if not ready:
                        raise RuntimeError('proxy transfer timed out')
                    for source in ready:
                        data = source.recv(65536)
                        if not data:
                            raise RuntimeError('transfer ended before fault injection')
                        target = server if source is client else client
                        target.sendall(data)
                        if source is counted:
                            self.bytes += len(data)
                # EOF at both ends, without terminating either rsync process.
                for connection in sockets:
                    connection.shutdown(socket.SHUT_RDWR)
        except Exception as exc:
            self.error = str(exc)


def main():
    rsync = sys.argv[1] if len(sys.argv) > 1 else 'rsync'
    helper = sys.argv[2] if len(sys.argv) > 2 else None
    if helper is None:
        raise SystemExit('Pass the compiled wingui test executable as the second argument to verify GUI collision protection.')
    helper_env = dict(os.environ, FLYSSH_RECOVERY_TEST_HELPER='1')
    if os.name == 'nt':
        helper_env['FLYSSH_TEST_BASH'] = os.path.join(os.path.dirname(rsync), 'bash.exe')
        helper_env['PATH'] = os.path.dirname(rsync) + os.pathsep + helper_env.get('PATH', '')
    def gui(mode, action, path, option):
        return subprocess.check_output([helper, '-test.run=^TestRsyncRecoveryProcessHelper$', '--',
                                        mode, action, path, option], env=helper_env, stderr=subprocess.PIPE)
    def snapshot(mode, target, owned):
        result = gui(mode, 'scan', target, 'owned' if owned else 'scan')
        return set(result.decode().rstrip('\x00').split('\x00')) if result else set()
    root = tempfile.mkdtemp(prefix="flyssh-resume-[quote'] space-")
    daemon = None
    children = []
    try:
        module = os.path.join(root, 'module')
        os.mkdir(module)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        config = os.path.join(root, 'rsyncd.conf')
        with open(config, 'w') as stream:
            stream.write('use chroot = false\nread only = false\ntimeout = 10\n'
                         'pid file = {0}/daemon.pid\n[fixture]\npath = {0}/module\n'.format(rsync_path(root)))
        daemon = subprocess.Popen([rsync, '--daemon', '--no-detach', '--address=127.0.0.1',
                                   '--port=' + str(port), '--config=' + rsync_path(config)],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for _ in range(100):
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=0.1):
                    break
            except OSError:
                if daemon.poll() is not None:
                    raise RuntimeError(daemon.stderr.read().decode())
                time.sleep(0.05)
        reports = []
        for scenario in ('upload', 'download', 'partial-file-collision', 'partial-link-collision', 'partial-directory-collision',
                         'local-partial-file-collision', 'local-partial-link-collision', 'local-partial-directory-collision',
                         'local-uppercase-partial-file-collision'):
            if 'uppercase' in scenario and os.name != 'nt':
                continue
            direction = 'download' if scenario == 'download' or scenario.startswith('local-') else 'upload'
            local = os.path.join(root, scenario)
            remote = os.path.join(module, scenario)
            os.mkdir(local)
            os.mkdir(remote)
            source_dir, target_dir = (local, remote) if direction == 'upload' else (remote, local)
            source = os.path.join(source_dir, 'payload.bin')
            target = os.path.join(target_dir, 'payload.bin')
            with open(source, 'wb') as stream:
                stream.write(os.urandom(32 * 1024 * 1024))
            with open(target, 'wb') as stream:
                stream.write(b'previous complete destination\n' * 100)
            old_hash = digest(target)
            reserved = os.path.join(target_dir, '.FLYSSH-PARTIAL' if 'uppercase' in scenario else '.flyssh-partial')
            sentinel = None
            if scenario.endswith('partial-file-collision'):
                sentinel = reserved
                with open(sentinel, 'wb') as stream:
                    stream.write(b'existing user file: must not change')
            if scenario.endswith('partial-link-collision'):
                outside = os.path.join(root, scenario + '-outside')
                os.mkdir(outside)
                sentinel = os.path.join(outside, 'payload.bin')
                with open(sentinel, 'wb') as stream:
                    stream.write(b'existing external file: must not change')
                if os.name == 'nt':
                    subprocess.check_call([os.path.join(os.path.dirname(rsync), 'ln.exe'), '-s',
                                           rsync_path(outside), rsync_path(reserved)])
                else:
                    os.symlink(outside, reserved)
            if scenario.endswith('partial-directory-collision'):
                os.mkdir(reserved)
                sentinel = os.path.join(reserved, 'payload.bin')
                with open(sentinel, 'wb') as stream:
                    stream.write(b'existing user data inside unowned partial directory')
            sentinel_hash = digest(sentinel) if sentinel else None
            mode = 'remote' if direction == 'upload' else 'local'
            if sentinel:
                try:
                    snapshot(mode, target_dir, True)
                except subprocess.CalledProcessError:
                    assert digest(sentinel) == sentinel_hash
                    assert digest(target) == old_hash
                    reports.append(dict(scenario=scenario, gui_preflight_refused=True,
                                        rsync_started=False, existing_data_preserved=True))
                    continue
                raise AssertionError('GUI allowed unsafe reserved-name collision: ' + scenario)
            before = snapshot(mode, target_dir, True)
            def operands(transfer_port):
                url = 'rsync://127.0.0.1:{0}/fixture/{1}/'.format(transfer_port, scenario)
                return [rsync_path(source), url] if direction == 'upload' else [url + 'payload.bin', rsync_path(local) + '/']
            # Explicitly disable whole-file: local optimization must not hide reuse.
            flags = [rsync, '-avh', '--partial-dir=.flyssh-partial', '--no-whole-file']
            proxy = CutProxy(port, direction == 'upload')
            child = subprocess.Popen(flags + ['--bwlimit=1024', '--timeout=10'] + operands(proxy.port),
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            children.append(child)
            output = child.communicate(timeout=30)[0].decode(errors='replace')
            proxy.thread.join(timeout=5)
            assert not proxy.thread.is_alive(), 'proxy failed to terminate'
            assert proxy.error is None, proxy.error + '\n' + output if proxy.error else output
            assert child.returncode != 0, 'transfer completed before interruption'
            partial = os.path.join(target_dir, '.flyssh-partial', 'payload.bin')
            for _ in range(200):
                if os.path.isfile(partial) and os.path.getsize(partial) > 0:
                    break
                time.sleep(0.05)
            assert os.path.isfile(partial), 'no saved partial: ' + output
            partial_size = os.path.getsize(partial)
            assert 0 < partial_size < os.path.getsize(source)
            assert digest(target) == old_hash, 'old destination was damaged'
            # Deliberately perform NO postflight after the network failure:
            # pre-created ownership must survive even a prolonged outage.
            assert before, 'root recovery directory was not prepared before transfer'
            retry_before = snapshot(mode, target_dir, True)
            assert retry_before == before, 'pre-registered partial data was not accepted for retry'
            result = subprocess.check_output(flags + ['--stats', '--no-human-readable'] + operands(port),
                                             stderr=subprocess.STDOUT, timeout=30).decode()
            match = re.search(r'Matched data: ([\d,]+) bytes', result)
            assert match, result
            matched = int(match.group(1).replace(',', ''))
            assert matched > 0, result
            assert digest(source) == digest(target), 'final SHA256 mismatch'
            for directory in snapshot(mode, target_dir, False) & retry_before:
                gui(mode, 'update', directory, 'clean')
            assert not os.path.exists(os.path.dirname(partial)), 'successful retry left partial directory'
            reports.append(dict(direction=direction, interrupted_exit=child.returncode,
                                fault='proxy socket EOF', postflight_skipped=True, proxy_bytes=proxy.bytes,
                                partial_bytes=partial_size, old_target_sha256=old_hash,
                                old_target_preserved=True, matched_bytes=matched,
                                final_sha256=digest(target), partial_cleaned=True))
        source_tree = os.path.join(root, 'source-tree')
        target_tree = os.path.join(root, 'target-tree')
        os.makedirs(os.path.join(source_tree, '.flyssh-partial'))
        os.mkdir(target_tree)
        with open(os.path.join(source_tree, '.flyssh-partial', 'user-data'), 'wb') as stream:
            stream.write(b'reserved source directory is excluded by rsync')
        subprocess.check_output([rsync, '-avh', '--partial-dir=.flyssh-partial',
                                 rsync_path(source_tree) + '/', rsync_path(target_tree) + '/'], stderr=subprocess.STDOUT)
        assert not os.path.exists(os.path.join(target_tree, '.flyssh-partial', 'user-data'))
        assert os.path.isfile(os.path.join(source_tree, '.flyssh-partial', 'user-data'))
        reports.append(dict(scenario='reserved-source-directory', excluded=True, source_preserved=True))
        print(json.dumps(dict(rsync_version=subprocess.check_output([rsync, '--version']).decode().splitlines()[0],
                              transport='isolated loopback daemon', results=reports), indent=2))
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)
        if daemon is not None:
            if daemon.poll() is None:
                daemon.terminate()
            daemon.wait(timeout=10)
        # Only this invocation's newly created temporary root is removed.
        assert os.path.basename(root).startswith('flyssh-resume-')
        shutil.rmtree(root)


if __name__ == '__main__':
    try:
        main()
    except subprocess.CalledProcessError as error:
        print((error.stderr or b'').decode(errors='replace'), file=sys.stderr)
        raise
