"""新示例的真实网络回归和同源码 echo 性能对比。

在临时 user/network namespace 中运行，不改主机网络或其他任务的 CPU 亲和性：
  unshare --user --map-root-user --net python3 tests/examples_lab.py --suite all
手动逐条命令见 README.md。本文件是测试工具，不是应用启动入口。
"""
import argparse
import hashlib
import json
import os
import resource
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
SERVER_IP, CLIENT_IP = '192.168.0.119', '192.168.0.2'
TICKS = os.sysconf('SC_CLK_TCK')
CLIENTS = [('tcp_client', 1), ('tcp_client_multi', 16),
           ('tcp_client_epoll', 32)]


def command(args, **kw):
    return subprocess.run([str(x) for x in args], check=True, **kw)


def task_ticks(path):
    fields = path.read_text().rsplit(')', 1)[1].split()
    return int(fields[11]) + int(fields[12])


def threads(pid):
    result = {}
    for task in Path(f'/proc/{pid}/task').iterdir():
        try:
            tid = int(task.name)
            result[tid] = dict(name=(task/'comm').read_text().strip(),
                               ticks=task_ticks(task/'stat'), affinity=sorted(os.sched_getaffinity(tid)))
        except FileNotFoundError:
            continue
    return result


def core_ticks():
    result = {}
    for line in Path('/proc/stat').read_text().splitlines():
        fields = line.split()
        if fields and fields[0] in ('cpu28', 'cpu31'):
            values = [int(x) for x in fields[1:9]]
            result[fields[0]] = dict(total=sum(values), busy=sum(values)-values[3]-values[4],
                                      softirq=values[6], steal=values[7])
    return result


class Lab:
    def __init__(self, options):
        self.options = options
        self.out = PROJECT/'build/examples'/options.tag
        self.out.mkdir(parents=True, exist_ok=True)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith('USTACK_') and k != 'LD_PRELOAD'}
        self.env['PATH'] = '/usr/sbin:/sbin:/usr/local/bin:/usr/bin:/bin'
        os.environ['PATH'] = self.env['PATH']
        self.peer = self.server = None
        self.prefix = []
        self.checks, self.results = [], []
        self.serial = 0

    def save(self):
        (self.out/'checks.json').write_text(json.dumps(self.checks, indent=2)+'\n')
        (self.out/'results.json').write_text(json.dumps(self.results, indent=2)+'\n')

    def run_directory(self, role):
        directory = self.out/('run-'+role)
        directory.mkdir(exist_ok=True)
        server = role == 'server'
        values = dict(iface='example-s' if server else 'example-c',
                      ip=SERVER_IP if server else CLIENT_IP, cpus=28 if server else 31,
                      gateway='', trace=0, rto_ms=1000, connect_timeout_ms=3000)
        if getattr(self.options, 'backend', 'af_packet') == 'af_xdp':
            values['backend'] = 'af_xdp'
        (directory/'ustack.conf').write_text(''.join(f'{k} = {v}\n' for k, v in values.items()))
        return directory

    def binary(self, name, backend):
        return PROJECT/'build'/('kernel/'+name if backend == 'kernel' else name)

    def setup(self):
        for cpu in (28, 31):
            if cpu not in os.sched_getaffinity(0):
                raise RuntimeError(f'CPU {cpu} is unavailable')
        self.peer = subprocess.Popen(['unshare', '--net', 'sleep', '7200'], env=self.env)
        time.sleep(.15)
        self.prefix = ['nsenter', '--target', str(self.peer.pid), '--net', '--preserve-credentials']
        commands = [(['ip', 'link', 'set', 'lo', 'up']),
                    ['ip', 'link', 'add', 'example-s', 'type', 'veth', 'peer', 'name', 'example-c'],
                    ['ip', 'link', 'set', 'example-s', 'address', '02:00:00:00:00:01'],
                    ['ip', 'link', 'set', 'example-s', 'up'],
                    ['ip', 'link', 'set', 'example-c', 'netns', str(self.peer.pid)],
                    self.prefix+['ip', 'link', 'set', 'lo', 'up'],
                    self.prefix+['ip', 'link', 'set', 'example-c', 'address', '02:00:00:00:00:02'],
                    self.prefix+['ip', 'link', 'set', 'example-c', 'up']]
        for args in commands:
            command(args, env=self.env)
        # 旧验收保留关闭 offload 的默认值；公平性能对照还测新建 veth 的正常默认能力。
        if getattr(self.options, 'offloads', 'off') == 'off':
            for prefix, iface in [([], 'example-s'), (self.prefix, 'example-c')]:
                command(prefix+['ethtool', '-K', iface, 'tx', 'off', 'gro', 'off', 'gso', 'off', 'tso', 'off'],
                        env=self.env, stdout=subprocess.DEVNULL)
        metadata = dict(uname=os.uname()._asdict() if hasattr(os.uname(), '_asdict') else list(os.uname()),
                        affinity=sorted(os.sched_getaffinity(0)),
                        library_sha256=hashlib.sha256((PROJECT/'libustack.so').read_bytes()).hexdigest(),
                        compiler=command(['cc', '--version'], stdout=subprocess.PIPE, text=True).stdout,
                        cpu=command(['lscpu'], stdout=subprocess.PIPE, text=True).stdout,
                        server_cpu=28, client_cpu=31, cpu_accounting='/proc/PID/task/TID/stat',
                        offload_profile=getattr(self.options, 'offloads', 'off'),
                        offloads={iface: command(prefix+['ethtool', '-k', iface], stdout=subprocess.PIPE,
                                                 text=True).stdout
                                  for prefix, iface in [([], 'example-s'), (self.prefix, 'example-c')]},
                        source_sha256={str(p.relative_to(PROJECT)): hashlib.sha256(p.read_bytes()).hexdigest()
                                       for p in sorted((PROJECT/'examples').glob('*')) if p.is_file()})
        (self.out/'metadata.json').write_text(json.dumps(metadata, indent=2)+'\n')

    def address_mode(self, backend, client=False):
        prefix, iface, ip = (self.prefix, 'example-c', CLIENT_IP) if client else ([], 'example-s', SERVER_IP)
        command(prefix+['ip', '-4', 'addr', 'flush', 'dev', iface], env=self.env)
        if backend == 'kernel':
            command(prefix+['ip', 'addr', 'add', ip+'/24', 'dev', iface], env=self.env)
        command(prefix+['ip', 'neigh', 'flush', 'dev', iface], env=self.env, stdout=subprocess.DEVNULL)

    def start(self, protocol, backend):
        self.stop()
        self.address_mode(backend)
        self.serial += 1
        self.log_path = self.out/f'{self.serial:03d}-{backend}-{protocol}-server.log'
        with self.log_path.open('w') as log:
            self.server = subprocess.Popen(['taskset', '-c', '28', str(self.binary(protocol+'_server', backend))],
                                           cwd=self.run_directory('server'), env=self.env,
                                           stdout=log, stderr=subprocess.STDOUT)
        deadline = time.monotonic()+10
        while time.monotonic() < deadline:
            if self.server.poll() is not None:
                raise RuntimeError(self.log_path.read_text())
            if 'echo ready:' in self.log_path.read_text():
                break
            time.sleep(.03)
        else:
            raise RuntimeError('server startup timeout: '+str(self.log_path))
        for info in threads(self.server.pid).values():
            assert info['affinity'] == [28], info

    def stop(self):
        if self.server is not None:
            if self.server.poll() is None:
                self.server.terminate()
                try:
                    self.server.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    self.server.kill(); self.server.wait()
                    raise RuntimeError('server did not stop')
            assert self.server.returncode in (0, -signal.SIGTERM), (self.server.returncode, self.log_path)
            self.server = None

    def check(self, name, args, backend='kernel', expected=0, timeout=90):
        result = subprocess.run(self.prefix+['taskset', '-c', '31']+[str(x) for x in args],
                                cwd=self.run_directory('client'), env=self.env,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)
        item = dict(name=name, returncode=result.returncode, output=result.stdout)
        self.checks.append(item); self.save()
        if expected == 'failure':
            assert result.returncode == 1 and 'failed=' in result.stdout, item
        else:
            assert result.returncode == expected, item
        print('PASS', name, result.stdout.strip().splitlines()[-1:] or '', flush=True)
        return result.stdout

    def functional(self):
        for server_backend in ('kernel', 'ustack'):
            self.start('tcp', server_backend)
            for client_backend in ('kernel', 'ustack'):
                self.address_mode(client_backend, client=True)
                for name, count in CLIENTS:
                    for size in (64, 32768):
                        self.check(f'{client_backend} {name} -> {server_backend} TCP, c={count}, bytes={size}',
                                   [self.binary(name, client_backend), SERVER_IP, '9999', 'hello',
                                    '-c', count, '-n', 10 if size == 64 else 3, '-s', size, '-q'])
            self.address_mode('kernel', client=True)
            self.check(server_backend+' TCP binary/half-close/backpressure',
                       ['python3', PROJECT/'tests/echo_verify.py', '--tcp-only', '--workers', '8', '--bytes', '1048576'])
            if server_backend == 'ustack':
                self.check('ARP', ['arping', '-I', 'example-c', '-c', '2', SERVER_IP])
                self.check('ICMP odd', ['ping', '-c', '2', '-W', '3', '-s', '57', SERVER_IP])
                self.check('ICMP MTU', ['ping', '-c', '2', '-W', '3', '-M', 'do', '-s', '1472', SERVER_IP])
            # 损伤测试只验证可靠性，不混入无损耗性能对比。
            # AF_XDP TX 绕过本端 qdisc；明确在原生对端出口施加损伤，不伪称双出口均生效。
            damage_paths = [([], 'example-s'), (self.prefix, 'example-c')]
            xdp = server_backend == 'ustack' and getattr(self.options, 'backend', 'af_packet') == 'af_xdp'
            if xdp:
                damage_paths = [(self.prefix, 'example-c')]
            for prefix, iface in damage_paths:
                command(prefix+['tc', 'qdisc', 'add', 'dev', iface, 'root', 'netem',
                                'delay', '2ms', '1ms', 'loss', '1%', 'reorder', '25%', '50%'], env=self.env)
            try:
                self.check(server_backend+(' TCP peer-egress loss/delay/reorder' if xdp else ' TCP bidirectional loss/delay/reorder'),
                           [self.binary('tcp_client_epoll', 'kernel'), SERVER_IP, '9999',
                            '-c', 8, '-n', 10, '-s', 4096, '-t', 30000, '-q'], timeout=120)
                (self.out/(server_backend+'-netem.txt')).write_text(''.join(
                    command(prefix+['tc', '-s', 'qdisc', 'show', 'dev', iface],
                            stdout=subprocess.PIPE, text=True).stdout
                    for prefix, iface in damage_paths))
            finally:
                for prefix, iface in damage_paths:
                    command(prefix+['tc', 'qdisc', 'del', 'dev', iface, 'root'], env=self.env)
            self.start('udp', server_backend)
            for client_backend in ('kernel', 'ustack'):
                self.address_mode(client_backend, client=True)
                for size in (0, 1, 64, 1472):
                    self.check(f'{client_backend} UDP -> {server_backend}, bytes={size}',
                               [self.binary('udp_client', client_backend), SERVER_IP, '8889',
                                '-n', 10, '-s', size, '-q'])
            self.stop()
        self.failure_checks()

    def failure_checks(self):
        # 故意错误/沉默的内核对端，确认“send 成功”不会被误报为 echo 成功。
        source = '''import socket,sys,threading,time
kind,behavior=sys.argv[1:]
s=socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind=='tcp' else socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('0.0.0.0',9999 if kind=='tcp' else 8889))
def serve(c):
    try:
        while True:
            data=c.recv(65536)
            if not data:break
            if behavior=='corrupt':c.sendall(b'X'*len(data))
    except OSError:pass
    finally:c.close()
if kind=='tcp':
    s.listen(256);print('ready',flush=True)
    while True:
        c,a=s.accept();threading.Thread(target=serve,args=(c,),daemon=True).start()
else:
    print('ready',flush=True)
    while True:
        data,a=s.recvfrom(65536)
        if behavior=='corrupt':s.sendto(b'X'*len(data),a)
'''
        self.address_mode('kernel')
        for protocol in ('tcp', 'udp'):
            for behavior in ('corrupt', 'silent'):
                log_path = self.out/f'fault-{protocol}-{behavior}.log'
                with log_path.open('w') as log:
                    peer = subprocess.Popen(['taskset', '-c', '28', 'python3', '-u', '-c', source,
                                             protocol, behavior], env=self.env, stdout=log, stderr=subprocess.STDOUT)
                try:
                    for _ in range(100):
                        if 'ready' in log_path.read_text(): break
                        if peer.poll() is not None: raise RuntimeError(log_path.read_text())
                        time.sleep(.02)
                    for backend in ('kernel', 'ustack'):
                        self.address_mode(backend, client=True)
                        for name, count in CLIENTS if protocol == 'tcp' else [('udp_client', 1)]:
                            self.check(f'{backend} {name} rejects {behavior}',
                                       [self.binary(name, backend), SERVER_IP,
                                        '9999' if protocol == 'tcp' else '8889', '-c', min(count, 4),
                                        '-n', 1, '-s', 64, '-t', 100, '-q'], expected='failure', timeout=30)
                finally:
                    peer.terminate(); peer.wait(timeout=5)

    def benchmark(self):
        cases = [('tcp', c, 64, p) for p in (1, 16) for c in (1, 16, 64)]
        cases += [('tcp', 16, 1024, 1), ('udp', 1, 64, 1), ('udp', 1, 64, 16), ('udp', 1, 1024, 16)]
        self.address_mode('kernel', client=True)
        for round_id in range(self.options.rounds):
            modes = ('kernel', 'ustack') if round_id % 2 == 0 else ('ustack', 'kernel')
            for backend in modes:
                for protocol in ('tcp', 'udp'):
                    self.start(protocol, backend)
                    for proto, count, size, depth in cases:
                        if proto != protocol: continue
                        self.address_mode('kernel', client=True)
                        before, cores_before = threads(self.server.pid), core_ticks()
                        child_before = resource.getrusage(resource.RUSAGE_CHILDREN)
                        start = time.monotonic()
                        result = command(self.prefix+['taskset', '-c', '31', PROJECT/'build/bench_net',
                                         proto, SERVER_IP, '9999' if proto == 'tcp' else '8889',
                                         count, size, self.options.seconds, depth],
                                         env=self.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                         text=True, timeout=self.options.seconds+30)
                        elapsed = time.monotonic()-start
                        child_after = resource.getrusage(resource.RUSAGE_CHILDREN)
                        after, cores_after = threads(self.server.pid), core_ticks()
                        item = json.loads(result.stdout)
                        item.update(backend=backend, round=round_id, wall_seconds=elapsed, server_pid=self.server.pid,
                                    client_cpu_percent=100*((child_after.ru_utime-child_before.ru_utime)+
                                                           (child_after.ru_stime-child_before.ru_stime))/elapsed,
                                    server_threads=[dict(tid=tid, name=info['name'], affinity=info['affinity'],
                                                         cpu_percent=100*(info['ticks']-before[tid]['ticks'])/TICKS/elapsed)
                                                    for tid, info in after.items() if tid in before],
                                    cpu_cores={core: dict(busy_percent=100*(now['busy']-cores_before[core]['busy'])/
                                                         (now['total']-cores_before[core]['total']),
                                                         softirq_seconds=(now['softirq']-cores_before[core]['softirq'])/TICKS,
                                                         steal_seconds=(now['steal']-cores_before[core]['steal'])/TICKS)
                                               for core, now in cores_after.items()})
                        item['server_cpu_percent'] = sum(t['cpu_percent'] for t in item['server_threads'])
                        self.results.append(item); self.save()
                        print('RESULT', backend, 'round='+str(round_id), proto, 'c='+str(count),
                              'bytes='+str(size), 'P='+str(depth), 'QPS='+str(item['qps']),
                              'P99ms='+str(item['batch_rtt_p99_ms']), flush=True)
                    self.stop()

    def cleanup(self):
        try:
            self.stop()
        finally:
            if self.peer is not None:
                self.peer.terminate(); self.peer.wait(timeout=5)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--suite', choices=('functional', 'benchmark', 'all'), default='functional')
    p.add_argument('--tag', default='verify')
    p.add_argument('--backend', choices=('af_packet', 'af_xdp'), default='af_packet')
    p.add_argument('--seconds', type=float, default=5)
    p.add_argument('--rounds', type=int, default=3)
    args = p.parse_args()
    if not args.tag or any(c not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_' for c in args.tag):
        p.error('tag must contain only letters, digits, hyphens or underscores')
    if not .1 <= args.seconds <= 120 or not 1 <= args.rounds <= 20:
        p.error('seconds must be .1..120; rounds must be 1..20')
    lab = Lab(args)
    try:
        lab.setup()
        if args.suite in ('functional', 'all'): lab.functional()
        if args.suite in ('benchmark', 'all'): lab.benchmark()
        print('ALL CHECKS PASS', lab.out, flush=True)
    finally:
        lab.cleanup()


if __name__ == '__main__':
    main()
