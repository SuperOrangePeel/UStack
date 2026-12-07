"""真实 iperf3 3.9 四种角色验收，在匿名 user/network namespace 内运行。

只给被测用户态端设置 LD_PRELOAD；对端和内核对照保留原生 socket。
每项检查双方 JSON、收发字节，以及运行时库、fd 类型和线程 CPU 归属。
手动命令见 README.md，本文件只是验证工具。
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time

from examples_lab import Lab, PROJECT, SERVER_IP, CLIENT_IP, threads

PAIRS = [('kernel', 'kernel'), ('ustack', 'kernel'), ('kernel', 'ustack'), ('ustack', 'ustack')]


def process_snapshot(pid):
    """区分用户态 eventfd、内核 IPv4 socket 和 DPDK 的 AF_PACKET socket。"""
    process = Path(f'/proc/{pid}')
    libraries = sorted({line.split()[-1] for line in (process/'maps').read_text().splitlines()
                        if 'libustack.so' in line})
    links = {}
    for fd in (process/'fd').iterdir():
        try:
            links[fd.name] = os.readlink(fd)
        except FileNotFoundError:
            pass
    inet_inodes = set()
    for name in ('tcp', 'udp'):
        for line in (process/'net'/name).read_text().splitlines()[1:]:
            inet_inodes.add(line.split()[9])
    native = [fd for fd, link in links.items()
              if link.startswith('socket:[') and link[8:-1] in inet_inodes]
    return dict(pid=pid, libraries=libraries,
                eventfds=[fd for fd, link in links.items() if link == 'anon_inode:[eventfd]'],
                native_ipv4_fds=native, threads=list(threads(pid).values()),
                cgroup=(process/'cgroup').read_text().strip())


class IperfLab(Lab):
    def __init__(self, options):
        super().__init__(options)
        self.out = options.output_root/options.tag
        self.out.mkdir(parents=True, exist_ok=True)
        if (self.out/'results.json').exists():
            raise RuntimeError('tag 已有结果，请使用新 tag，避免覆盖原始证据。')

    def setup(self):
        super().setup()
        version = subprocess.check_output([self.options.iperf, '--version'], text=True)
        if not version.startswith(('iperf 3.9 ', 'iperf 3.14 ')):
            raise RuntimeError('此验收针对单线程 iperf3 3.9/3.14；新版多网络线程尚未适配。')
        os.sched_setaffinity(0, set(range(28)))
        os.sched_setaffinity(self.peer.pid, set(range(28)))
        metadata = json.loads((self.out/'metadata.json').read_text())
        metadata.update(backend=self.options.backend, iperf_version=version, iperf_binary=str(self.options.iperf),
                        iperf_sha256=hashlib.sha256(self.options.iperf.read_bytes()).hexdigest(),
                        orchestrator_affinity=sorted(os.sched_getaffinity(0)),
                        core_sources={str(p.relative_to(PROJECT)): hashlib.sha256(p.read_bytes()).hexdigest()
                                      for p in sorted((PROJECT/'src').glob('*')) if p.is_file()})
        (self.out/'metadata.json').write_text(json.dumps(metadata, indent=2)+'\n')

    def wait_server(self, process, backend, error_file):
        deadline = time.monotonic()+10
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(error_file.read_text())
            if backend == 'ustack':
                ready = 'userspace IPv4' in error_file.read_text()
            else:
                ready = any(line.split()[3] == '0A' and line.split()[1].endswith(':1451')
                            for line in Path(f'/proc/{process.pid}/net/tcp').read_text().splitlines()[1:])
            if ready:
                time.sleep(.03)
                return
            time.sleep(.02)
        raise RuntimeError('iperf3 server did not become ready: '+error_file.read_text())

    def verify_snapshot(self, process, backend, cpu, streams):
        snapshot = process_snapshot(process.pid)
        expected = [] if backend == 'kernel' else [str(PROJECT/'libustack.so')]
        assert snapshot['libraries'] == expected, snapshot
        assert all(t['affinity'] == [cpu] for t in snapshot['threads']), snapshot
        if backend == 'ustack':
            assert len(snapshot['eventfds']) >= streams+1, snapshot
            assert not snapshot['native_ipv4_fds'], snapshot
        else:
            assert len(snapshot['native_ipv4_fds']) >= streams+1, snapshot
        return snapshot

    def run_case(self, protocol, server_backend, client_backend, reverse=False,
                 streams=1, round_id=0, extra=(), length=1200, rate=None):
        label = f'{protocol}-s{server_backend}-c{client_backend}-r{int(reverse)}-p{streams}-n{round_id}'
        if extra:
            label += '-'+''.join(str(x).replace('-', '') for x in extra)
        if protocol == 'udp':
            label += f'-l{length}-b{rate or self.options.udp_rate}'
        self.address_mode(server_backend)
        self.address_mode(client_backend, client=True)
        args = {'server': [self.options.iperf, '-4', '-s', '-1', '-B', SERVER_IP, '-J'],
                'client': [self.options.iperf, '-4', '-c', SERVER_IP, '-B', CLIENT_IP, '-t', str(self.options.seconds),
                           '-P', str(streams), '-J', *extra]}
        if reverse:
            args['client'] += ['-R']
        if protocol == 'udp':
            args['client'] += ['-u', '-b', rate or self.options.udp_rate]
            if length is not None:
                args['client'] += ['-l', str(length)]
        processes, files, paths, snapshots = {}, [], {}, {}
        backends = {'server': server_backend, 'client': client_backend}
        try:
            for role in ('server', 'client'):
                env = dict(self.env)
                if backends[role] == 'ustack':
                    env['LD_PRELOAD'] = str(PROJECT/'libustack.so')
                paths[role] = self.out/(label+'-'+role+'.json')
                error_path = self.out/(label+'-'+role+'.stderr')
                output, error = paths[role].open('w'), error_path.open('w')
                files.extend([output, error])
                prefix = [] if role == 'server' else self.prefix
                processes[role] = subprocess.Popen(prefix+['taskset', '-c', '28' if role == 'server' else '31',
                                                          *map(str, args[role])],
                                                   cwd=self.run_directory(role), env=env,
                                                   stdout=output, stderr=error)
                if role == 'server':
                    self.wait_server(processes[role], server_backend, error_path)
            deadline = time.monotonic()+self.options.seconds+25
            while processes['client'].poll() is None:
                if time.monotonic() > deadline:
                    raise RuntimeError(label+' timed out')
                if len(snapshots) != 2:
                    for role, cpu in [('server', 28), ('client', 31)]:
                        if role in snapshots or processes[role].poll() is not None:
                            continue
                        try:
                            snapshots[role] = self.verify_snapshot(processes[role], backends[role], cpu, streams)
                        except (AssertionError, FileNotFoundError, ProcessLookupError):
                            pass  # 等控制连接和全部数据流建立后再取样；结束时必须拿到有效快照。
                time.sleep(.02)
            processes['server'].wait(timeout=10)
            data = {role: json.loads(path.read_text()) for role, path in paths.items()}
            for role in ('server', 'client'):
                assert processes[role].returncode == 0 and 'error' not in data[role], (label, role, data[role])
                assert data[role].get('end', {}).get('streams'), (label, role, data[role])
            assert len(snapshots) == 2, (label, snapshots)
            sender, receiver = ('server', 'client') if reverse else ('client', 'server')
            # 3.9 接收端 UDP JSON 的 end.sum.bytes 可能为零；保留原始 JSON，按接收端区间累计。
            received = sum(interval['sum']['bytes'] for interval in data[receiver]['intervals'])
            sent = sum(interval['sum']['bytes'] for interval in data[sender]['intervals'])
            assert received > 0 and sent > 0, (label, sent, received)
            end = data[receiver]['end']
            summary = end['sum'] if protocol == 'udp' else end['sum_received']
            seconds = summary['seconds']
            item = dict(label=label, protocol=protocol, server_backend=server_backend,
                        client_backend=client_backend, reverse=reverse, streams=streams, round=round_id,
                        sent_bytes=sent, received_bytes=received, receiver_seconds=seconds,
                        receiver_mbps=received*8/seconds/1e6, snapshots=snapshots,
                        command={role: list(map(str, value)) for role, value in args.items()},
                        output={role: path.name for role, path in paths.items()})
            if protocol == 'udp':
                item.update(packets=summary['packets'], lost_packets=summary['lost_packets'],
                            lost_percent=summary['lost_percent'], jitter_ms=summary['jitter_ms'])
                assert item['packets'] > 0 and item['lost_percent'] < 5, item
            self.results.append(item)
            self.save()
            print('PASS', label, f'{item["receiver_mbps"]:.3f} Mbit/s', flush=True)
        finally:
            for process in processes.values():
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill(); process.wait()
            for file in files:
                file.close()

    def verify(self):
        for round_id in range(self.options.rounds):
            for server, client in PAIRS[round_id % 4:]+PAIRS[:round_id % 4]:
                for protocol in ('tcp', 'udp'):
                    self.run_case(protocol, server, client, round_id=round_id)
        for server, client in PAIRS:
            for protocol in ('tcp', 'udp'):
                self.run_case(protocol, server, client, reverse=True)
                for reverse in (False, True):
                    self.run_case(protocol, server, client, reverse=reverse, streams=4)
        for server, client in PAIRS[1:]:
            self.run_case('tcp', server, client, extra=('-N',))
            self.run_case('tcp', server, client, extra=('-w', '32K'))
            self.run_case('udp', server, client, length=None, rate='1M')
            self.run_case('udp', server, client, length=1472, rate='1M')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--iperf', type=Path, default=PROJECT/'build/iperf3')
    parser.add_argument('--backend', choices=('af_packet', 'af_xdp'), default='af_packet')
    parser.add_argument('--tag', default='final')
    parser.add_argument('--output-root', type=Path, default=PROJECT/'build/iperf3-tests')
    parser.add_argument('--seconds', type=int, default=3)
    parser.add_argument('--rounds', type=int, default=3)
    parser.add_argument('--udp-rate', default='10M')
    options = parser.parse_args()
    if not options.tag.replace('-', '').replace('_', '').isalnum():
        parser.error('invalid tag')
    if not 2 <= options.seconds <= 30 or not 1 <= options.rounds <= 5:
        parser.error('seconds must be 2..30, rounds must be 1..5')
    options.iperf = options.iperf.resolve()
    options.output_root = options.output_root.resolve()
    lab = IperfLab(options)
    try:
        lab.setup()
        lab.verify()
        print('ALL IPERF3 CHECKS PASS', len(lab.results), lab.out, flush=True)
    finally:
        lab.cleanup()


if __name__ == '__main__':
    main()
