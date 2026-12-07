"""单线程归属、Redis 回归及内核/当前用户态栈对照。

在临时 user/network namespace 内运行；不修改主机网口或其他进程亲和性。
手动启动服务见 README.md；仅显式提供 --baseline 时比较历史版本。
"""
import argparse
import csv
import hashlib
import io
import json
import os
import re
import subprocess
import time
from pathlib import Path

from examples_lab import Lab, PROJECT, SERVER_IP, command, threads, core_ticks, TICKS

REDIS = Path(os.environ.get('USTACK_REDIS_DIR', '/usr/bin'))


class SingleOwnerLab(Lab):
    def __init__(self, options):
        super().__init__(options)
        self.out = options.output_root/options.tag
        self.out.mkdir(parents=True, exist_ok=True)

    def binary(self, name, backend):
        return self.options.baseline/'build'/name if backend == 'baseline' else super().binary(name, backend)

    def library(self, backend):
        return (self.options.baseline if backend == 'baseline' else PROJECT)/'libustack.so'

    def setup(self):
        super().setup()
        metadata = json.loads((self.out/'metadata.json').read_text())
        metadata.update(baseline=str(self.options.baseline),
                        libraries={m: hashlib.sha256(self.library(m).read_bytes()).hexdigest()
                                   for m in (('baseline', 'ustack') if self.options.baseline else ('ustack',))},
                        core_sources={str(p.relative_to(PROJECT)): hashlib.sha256(p.read_bytes()).hexdigest()
                                      for p in sorted((PROJECT/'src').glob('*')) if p.is_file()},
                        redis_version=command([REDIS/'redis-server', '--version'],
                                              stdout=subprocess.PIPE, text=True).stdout)
        (self.out/'metadata.json').write_text(json.dumps(metadata, indent=2)+'\n')

    def verify_library(self, backend):
        maps = Path(f'/proc/{self.server.pid}/maps').read_text()
        libraries = {line.split()[-1] for line in maps.splitlines() if 'libustack.so' in line}
        expected = set() if backend == 'kernel' else {str(self.library(backend))}
        assert libraries == expected, (backend, libraries, expected)

    def cli(self, *parts):
        return command(self.prefix+[REDIS/'redis-cli', '--raw', '-h', SERVER_IP,
                                    '-p', '6379', *parts], env=self.env,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout.strip()

    def start_redis(self, backend, directory=None, aof=False):
        self.stop()
        self.address_mode(backend)
        directory = directory or self.out/('redis-data-'+backend)
        directory.mkdir(exist_ok=True)
        self.serial += 1
        self.log_path = self.out/f'{self.serial:03d}-{backend}-redis.log'
        env = dict(self.env)
        if backend != 'kernel':
            env['LD_PRELOAD'] = str(self.library(backend))
        args = ['taskset', '-c', '28', str(REDIS/'redis-server'), '--bind', SERVER_IP,
                '--port', '6379', '--protected-mode', 'no', '--save', '',
                '--appendonly', 'yes' if aof else 'no', '--dir', str(directory),
                '--dbfilename', 'dump.rdb', '--io-threads', '1', '--io-threads-do-reads', 'no']
        with self.log_path.open('w') as log:
            self.server = subprocess.Popen(args, cwd=self.run_directory('server'), env=env,
                                           stdout=log, stderr=subprocess.STDOUT)
        deadline = time.monotonic()+15
        while 'Ready to accept connections' not in self.log_path.read_text():
            if self.server.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError(self.log_path.read_text())
            time.sleep(.03)
        self.verify_library(backend)
        assert self.cli('PING') == 'PONG'
        assert self.cli('CONFIG', 'GET', 'io-threads').splitlines() == ['io-threads', '1']
        return directory

    def wait_persistence(self, field):
        deadline = time.monotonic()+30
        while True:
            info = self.cli('INFO', 'persistence')
            if field+':0' in info:
                return info
            if time.monotonic() >= deadline:
                raise RuntimeError(info)
            time.sleep(.05)

    def owner_regression(self):
        self.stop()
        self.address_mode('ustack')
        self.address_mode('kernel', client=True)
        peer_log = self.out/'socket-peer.log'
        with peer_log.open('w') as log:
            peer = subprocess.Popen(self.prefix+['python3', '-u', PROJECT/'tests/kernel_echo.py'],
                                    env=self.env, stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic()+5
            while 'ready' not in peer_log.read_text():
                if peer.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(peer_log.read_text())
                time.sleep(.02)
            trace = self.out/'socket-epoll.strace'
            result = command(['strace', '-f', '-s', '4096', '-o', trace, '-e',
                              'trace=epoll_ctl,epoll_wait,epoll_pwait,write',
                              'taskset', '-c', '28', PROJECT/'build/test_socket'],
                             cwd=self.run_directory('server'), env=self.env,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=45)
            guarded = trace.read_text().split('BEGIN USER EPOLL SYSCALL GUARD', 1)[1].split(
                'END USER EPOLL SYSCALL GUARD', 1)[0]
            calls = [line for line in guarded.splitlines() if re.search(r'\bepoll_(ctl|wait|pwait)\(', line)]
            # 只允许两个显式内核探针和一个原生管道 ADD，全部由 seccomp 返回 EPERM。
            assert len(calls) == 3 and all('= -1 EPERM' in line for line in calls), calls
            self.checks.append(dict(name='owner/socket/native/fork regression', returncode=0,
                                    output=result.stdout))
            self.checks.append(dict(name='managed epoll syscall boundary', returncode=0,
                                    guarded_managed_iterations=1000, explicit_native_probe_calls=calls,
                                    managed_epoll_syscalls=0))
            self.save()
            print(result.stdout, flush=True)
        finally:
            peer.terminate(); peer.wait(timeout=5)

    def redis_regression(self):
        self.address_mode('kernel', client=True)
        directory = self.start_redis('ustack')
        self.check('Redis binary/concurrency/pipeline/transaction/pubsub',
                   ['python3', PROJECT/'tests/redis_verify.py'])
        assert self.cli('SET', 'ustack:durable', 'single-owner') == 'OK'
        assert 'Background saving started' in self.cli('BGSAVE')
        info = self.wait_persistence('rdb_bgsave_in_progress')
        assert 'rdb_last_bgsave_status:ok' in info
        assert (directory/'dump.rdb').stat().st_size > 0
        self.stop()
        self.start_redis('kernel', directory=directory)
        assert self.cli('GET', 'ustack:durable') == 'single-owner'
        assert self.cli('STRLEN', 'ustack:binary') == '1048576'
        self.stop()
        self.start_redis('ustack', directory=directory)
        assert self.cli('CONFIG', 'SET', 'appendonly', 'yes') == 'OK'
        self.wait_persistence('aof_rewrite_in_progress')
        assert 'Background append only file rewriting started' in self.cli('BGREWRITEAOF')
        info = self.wait_persistence('aof_rewrite_in_progress')
        assert 'aof_last_bgrewrite_status:ok' in info
        self.stop()
        # 用未加载本栈的 Redis 验证用户态服务产生的持久化文件，而非只检查文件存在。
        self.start_redis('kernel', directory=directory, aof=True)
        assert self.cli('GET', 'ustack:durable') == 'single-owner'
        assert self.cli('STRLEN', 'ustack:binary') == '1048576'
        assert self.cli('CONFIG', 'SET', 'appendonly', 'no') == 'OK'
        assert self.cli('SAVE') == 'OK'
        self.stop()
        self.start_redis('kernel', directory=directory)
        assert self.cli('GET', 'ustack:durable') == 'single-owner'
        assert self.cli('GET', 'ustack:transaction') == 'ok'
        self.checks.append(dict(name='Redis BGSAVE/AOF rewrite/native reload', returncode=0))
        self.save(); self.stop()
        print('PASS Redis BGSAVE/AOF rewrite/native reload', flush=True)

    def measured(self, args, label):
        before, cores_before = threads(self.server.pid), core_ticks()
        start = time.monotonic()
        result = command(self.prefix+['taskset', '-c', '31', *args], env=self.env,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=90)
        elapsed = time.monotonic()-start
        after, cores_after = threads(self.server.pid), core_ticks()
        cpu = sum(100*(v['ticks']-before[tid]['ticks'])/TICKS/elapsed
                  for tid, v in after.items() if tid in before)
        data = dict(server_cpu_percent=cpu, wall_seconds=elapsed,
                    server_threads=[dict(tid=tid, name=v['name'], affinity=v['affinity'])
                                    for tid, v in after.items()],
                    core_ticks_before=cores_before, core_ticks_after=cores_after)
        (self.out/(label+'.txt')).write_text(result.stdout)
        return result.stdout, data

    def benchmark(self):
        self.address_mode('kernel', client=True)
        modes = ['kernel', 'baseline', 'ustack'] if self.options.baseline else ['kernel', 'ustack']
        echo_cases = [('tcp', 1, 1), ('tcp', 16, 1), ('tcp', 64, 1),
                      ('tcp', 16, 16), ('udp', 1, 1), ('udp', 1, 16)]
        for round_id in range(self.options.rounds):
            for backend in modes[round_id % len(modes):]+modes[:round_id % len(modes)]:
                for protocol in ('tcp', 'udp'):
                    self.start(protocol, backend)
                    self.verify_library(backend)
                    for proto, count, depth in echo_cases:
                        if proto != protocol:
                            continue
                        label = f'r{round_id}-{backend}-{proto}-c{count}-p{depth}'
                        output, data = self.measured([PROJECT/'build/bench_net', proto, SERVER_IP,
                            '9999' if proto == 'tcp' else '8889', str(count), '64',
                            str(self.options.seconds), str(depth)], label)
                        item = json.loads(output)
                        assert item['lost'] == 0 and item['late'] == 0, item
                        item.update(data, backend=backend, round=round_id, workload='echo',
                                    protocol=proto, connections=count, pipeline=depth, value_bytes=64)
                        self.results.append(item); self.save()
                        print('RESULT', label, 'QPS', item['qps'], flush=True)
                self.start_redis(backend)
                value = 'x'*64
                for count, depth, requests in [(1, 1, 100000), (16, 16, 3000000)]:
                    for operation in ('GET', 'SET'):
                        assert self.cli('SET', 'ustack:bench', value) == 'OK'
                        args = [REDIS/'redis-benchmark', '-h', SERVER_IP, '-p', '6379', '--csv',
                                '-c', str(count), '-P', str(depth), '-n', '20000', operation,
                                'ustack:bench']+([value] if operation == 'SET' else [])
                        command(self.prefix+['taskset', '-c', '31', *args], env=self.env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                        assert self.cli('CONFIG', 'RESETSTAT') == 'OK'
                        args[args.index('-n')+1] = str(requests)
                        label = f'r{round_id}-{backend}-redis-{operation}-c{count}-p{depth}'
                        output, data = self.measured(args, label)
                        rows = list(csv.reader(io.StringIO(output)))
                        row = [r for r in rows if len(r) == 8 and not r[0].lower().startswith('test')][-1]
                        if operation == 'GET':
                            assert f'keyspace_hits:{requests}' in self.cli('INFO', 'stats').splitlines()
                        assert self.cli('GET', 'ustack:bench') == value
                        item = dict(data, backend=backend, round=round_id, workload='redis',
                                    operation=operation, connections=count, pipeline=depth, value_bytes=64,
                                    requests=requests, qps=float(row[1]), p99_ms=float(row[6]))
                        self.results.append(item); self.save()
                        print('RESULT', label, 'QPS', item['qps'], flush=True)
                self.stop()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--suite', choices=('functional', 'regression', 'benchmark', 'all'), default='all')
    p.add_argument('--tag', default='final')
    p.add_argument('--backend', choices=('af_packet', 'af_xdp'), default='af_packet')
    p.add_argument('--rounds', type=int, default=3)
    p.add_argument('--seconds', type=float, default=3)
    p.add_argument('--baseline', type=Path,
                   help='可选历史版本目录，包含 libustack.so 和 build/*_server；默认只测当前版本')
    p.add_argument('--output-root', type=Path, default=PROJECT/'build/regression')
    args = p.parse_args()
    if args.baseline and args.backend == 'af_xdp' and args.suite in ('benchmark', 'all'):
        p.error('历史库不支持 backend 配置；AF_XDP 选 functional/regression，性能使用 iperf3 对照工具')
    if args.baseline:
        args.baseline = args.baseline.resolve()
    args.output_root = args.output_root.resolve()
    if not args.tag or not all(c.isalnum() or c in '-_' for c in args.tag):
        p.error('invalid tag')
    if not 1 <= args.rounds <= 10 or not .5 <= args.seconds <= 30:
        p.error('invalid rounds/seconds')
    lab = SingleOwnerLab(args)
    try:
        lab.setup()
        if args.suite in ('functional', 'all'):
            lab.functional()
        if args.suite in ('functional', 'regression', 'all'):
            lab.owner_regression(); lab.redis_regression()
        if args.suite in ('benchmark', 'all'):
            lab.benchmark()
        print('ALL CHECKS PASS', lab.out, flush=True)
    finally:
        lab.cleanup()


if __name__ == '__main__':
    main()
