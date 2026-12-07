"""卸载实验工具：匿名 namespace + veth/bridge/TAP，不使用 Docker。

服务端 CPU28、客户端 CPU31；vhost worker 也限制到所属端的同一个 CPU。
kernel/af_xdp/virtio-off/virtio-on 交替运行，保存原始输出和两核 CPU。
此处桥接仅连接设备；用户态端没有内核 IP/TCP socket。
"""
import argparse
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import threading
import time
from types import SimpleNamespace

from examples_lab import Lab, PROJECT, SERVER_IP, CLIENT_IP, command, threads
from single_owner_lab import SingleOwnerLab, REDIS
from iperf3_lab import IperfLab, process_snapshot
from fair_bench import Sampler, device_state, write_json, IPERF

ROOT = PROJECT/'build/offload'
MODES = ['kernel', 'af_xdp', 'virtio-off', 'virtio-on']


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class OffloadLab(IperfLab, SingleOwnerLab):
    def setup(self):
        self.selection = 'virtio-on'
        super().setup()
        for prefix, interface, mac in [([], 'example-s', '02:00:00:00:00:01'),
                                       (self.prefix, 'example-c', '02:00:00:00:00:02')]:
            command(prefix+['ip','link','add','offload-br','type','bridge','stp_state','0','forward_delay','0'])
            command(prefix+['ip','link','set','offload-br','address',mac])
            command(prefix+['ip','link','set',interface,'master','offload-br'])
            command(prefix+['ip','link','set','offload-br','up'])
        self.initial_devices = device_state(self)
        self.worker_events = []
        self.monitor_errors = []
        self.monitor_done = threading.Event()
        self.monitor = threading.Thread(target=self.monitor_workers)
        self.monitor.start()
        self.all_results = []
        write_json(self.out/'experiment.json', dict(modes=self.options.modes,
            candidate_sha256=digest(PROJECT/'libustack.so'),
            server_cpu=28, client_cpu=31, vhost_cpu='same CPU as its application',
            topology='kernel: bridge local endpoint; AF_XDP: veth XDP endpoint; virtio: TAP bridge port',
            fairness='same veth pair, MTU1500, native peer, two-CPU budget; backend paths explicitly differ'))

    def create_taps(self):
        # 持久 TAP 每次重建，避免上一次协商的 TUN offload 状态残留。
        for prefix in ([], self.prefix):
            subprocess.run(prefix+['ip','link','del','offload-tap'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            command(prefix+['ip','tuntap','add','dev','offload-tap','mode','tap','vnet_hdr'])
            command(prefix+['ip','link','set','offload-tap','master','offload-br'])
            command(prefix+['ip','link','set','offload-tap','up'])

    def monitor_workers(self):
        os.sched_setaffinity(0, set(range(28)))
        known = set()
        own_cgroup = Path('/proc/self/cgroup').read_text()
        try:
            while not self.monitor_done.is_set():
                for process in Path('/proc').iterdir():
                    if not process.name.isdigit(): continue
                    try:
                        if (process/'cgroup').read_text() != own_cgroup: continue
                        if 'libustack.so' not in (process/'maps').read_text(): continue
                        owner = int(process.name)
                        affinity = os.sched_getaffinity(owner)
                        if affinity not in ({28}, {31}): continue
                        for task in (process/'task').iterdir():
                            name = (task/'comm').read_text().strip()
                            if not name.startswith('vhost-'): continue
                            tid = int(task.name)
                            before = os.sched_getaffinity(tid)
                            os.sched_setaffinity(tid, affinity)
                            if tid not in known:
                                self.worker_events.append(dict(tid=tid,owner=owner,name=name,
                                    original_affinity=sorted(before),affinity=sorted(affinity)))
                                known.add(tid)
                    except (FileNotFoundError, ProcessLookupError): pass
                self.monitor_done.wait(.2)
        except BaseException as error:
            self.monitor_errors.append(repr(error))

    def run_directory(self, role):
        directory = self.out/('run-'+role)
        directory.mkdir(exist_ok=True)
        server = role == 'server'
        virtio = self.selection.startswith('virtio-')
        values = dict(iface='offload-tap' if virtio else 'example-s' if server else 'example-c',
            backend='virtio_user' if virtio else 'af_xdp',
            ip=SERVER_IP if server else CLIENT_IP, cpus=28 if server else 31,
            trace=0,rto_ms=1000,connect_timeout_ms=5000)
        values['offload'] = int(self.selection == 'virtio-on')
        (directory/'ustack.conf').write_text(''.join(f'{k} = {v}\n' for k,v in values.items()))
        return directory

    def address_mode(self, backend, client=False):
        prefix = self.prefix if client else []
        interface = 'example-c' if client else 'example-s'
        for iface in (interface, 'offload-br'):
            command(prefix+['ip','-4','addr','flush','dev',iface])
        if backend == 'kernel':
            command(prefix+['ip','addr','add',(CLIENT_IP if client else SERVER_IP)+'/24','dev','offload-br'])
        command(prefix+['ip','neigh','flush','dev','offload-br'],stdout=subprocess.DEVNULL)

    def configure(self, mode):
        self.stop()
        self.selection = mode
        self.mode = 'kernel-native' if mode == 'kernel' else 'ustack-compatible'
        self.create_taps()
        for prefix, iface in [([], 'example-s'),(self.prefix,'example-c')]:
            features=self.initial_devices[iface]['features']
            values=dict(tx=features['tx-checksumming'],tso=features['tcp-segmentation-offload'],
                        gso=features['generic-segmentation-offload'],gro=features['generic-receive-offload'])
            if mode == 'af_xdp': values.update(tx='off',tso='off')
            command(prefix+['ethtool','-K',iface,*[x for k,v in values.items() for x in (k,v)]],
                    stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        self.address_mode('kernel',client=True)
        return 'kernel' if mode == 'kernel' else 'ustack'

    def check(self, name, args, **kwargs):
        args = list(args)
        if args and str(args[0]) == 'arping':
            args[args.index('-I') + 1] = 'offload-br'
        return super().check(name, args, **kwargs)

    def snapshot_devices(self):
        result=device_state(self)
        for role,prefix in [('server',[]),('client',self.prefix)]:
            result[role+'-tap']=command(prefix+['ethtool','-k','offload-tap'],stdout=subprocess.PIPE,text=True).stdout
        return result

    def measure(self, args, label, stop=True):
        path=self.out/(label+'.txt')
        with path.open('w') as output, Sampler(self,self.out/(label+'-cpu.json'),'application') as sampler:
            process=subprocess.Popen(self.prefix+['taskset','-c','31',*map(str,args)],
                env=self.env,stdout=output,stderr=subprocess.STDOUT)
            try:
                process.wait(timeout=180)
                assert process.returncode == 0,(label,path.read_text())
            finally:
                if process.poll() is None: process.kill();process.wait()
        snapshot=process_snapshot(self.server.pid)
        expected=[] if self.selection == 'kernel' else [str(PROJECT/'libustack.so')]
        assert snapshot['libraries'] == expected,(label,snapshot)
        assert all(x['affinity'] == [28] for x in snapshot['threads']),snapshot
        if expected: assert not snapshot['native_ipv4_fds'] and snapshot['eventfds'],snapshot
        if stop: self.stop()
        return path.read_text(),sampler.summary(),snapshot

    def echo_case(self, mode, protocol, connections, depth, round_id):
        backend=self.configure(mode)
        self.start(protocol,backend)
        label=f'echo-{protocol}-c{connections}-p{depth}-{mode}-r{round_id}'
        devices=self.snapshot_devices()
        text,cpu,snapshot=self.measure([PROJECT/'build/bench_net',protocol,SERVER_IP,
            9999 if protocol == 'tcp' else 8889,connections,64,self.options.seconds,depth],label)
        item=json.loads(text)
        assert item['messages'] and not item['lost'] and not item['late'],item
        item.update(label=label,workload='echo',mode=mode,round=round_id,cpu=cpu,
                    snapshot=snapshot,devices=devices,server_log=self.log_path.name)
        self.all_results.append(item);write_json(self.out/'results.json',self.all_results)
        print('RESULT',label,'QPS',item['qps'],flush=True)

    def redis_case(self, mode, operation, connections, depth, requests, round_id):
        backend=self.configure(mode);self.start_redis(backend)
        value='x'*64
        assert self.cli('SET','offload:bench',value)=='OK'
        args=[REDIS/'redis-benchmark','-h',SERVER_IP,'-p','6379','--csv','-c',connections,
              '-P',depth,'-n',20000,operation,'offload:bench']+([value] if operation=='SET' else [])
        command(self.prefix+['taskset','-c','31',*map(str,args)],env=self.env,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        assert self.cli('CONFIG','RESETSTAT')=='OK'
        args[args.index('-n')+1]=requests
        label=f'redis-{operation}-c{connections}-p{depth}-{mode}-r{round_id}'
        devices=self.snapshot_devices()
        # Redis 统计必须在停止 server 之前核对。
        text,cpu,snapshot=self.measure(args,label,stop=False)
        stats=self.cli('INFO','commandstats')
        assert f'cmdstat_{operation.lower()}:calls={requests},' in stats,stats
        if operation=='GET': assert f'keyspace_hits:{requests}' in self.cli('INFO','stats').splitlines()
        assert self.cli('GET','offload:bench')==value
        self.stop()
        row=[x for x in csv.reader(io.StringIO(text)) if len(x)==8 and not x[0].lower().startswith('test')][-1]
        item=dict(label=label,workload='redis',mode=mode,operation=operation,connections=connections,
            depth=depth,requests=requests,round=round_id,qps=float(row[1]),p99_ms=float(row[6]),
            cpu=cpu,snapshot=snapshot,devices=devices,server_log=self.log_path.name,commandstats=stats)
        self.all_results.append(item);write_json(self.out/'results.json',self.all_results)
        print('RESULT',label,'QPS',item['qps'],flush=True)

    def network_case(self, mode, protocol, reverse, streams, role, round_id):
        backend=self.configure(mode)
        server,client=(backend,'kernel') if role=='server' else ('kernel',backend)
        previous=self.out
        self.out=previous/f'iperf-{protocol}-r{int(reverse)}-p{streams}-{role}-{mode}-n{round_id}'
        self.out.mkdir();self.results=[]
        try:
            with Sampler(self,self.out/'cpu.json','iperf') as sampler:
                try:
                    self.run_case(protocol,server,client,reverse=reverse,streams=streams,round_id=round_id,
                                  rate=self.options.udp_rate if protocol=='udp' else None,length=1200)
                except AssertionError as error:
                    # 指定 UDP 负载超过处理能力时保留丢包结果，不冒充功能通过，也不丢弃失败样本。
                    item = error.args[0]
                    if not isinstance(item, dict) or 'lost_percent' not in item: raise
                    item['overload'] = True
                    self.results.append(item)
                    self.save()
            item=self.results[0]
            item.update(workload='iperf',mode=mode,role=role,cpu=sampler.summary(),
                devices=self.snapshot_devices(),raw_directory=self.out.name)
            self.all_results.append(item)
            self.out=previous;write_json(self.out/'results.json',self.all_results)
            print('RESULT',mode,role,protocol,reverse,streams,item['receiver_mbps'],'Mbit/s',flush=True)
        finally: self.out=previous;self.results=[]

    def cleanup(self):
        if hasattr(self,'monitor_done'):
            self.monitor_done.set();self.monitor.join(timeout=5)
            write_json(self.out/'vhost-workers.json',dict(workers=self.worker_events,errors=self.monitor_errors))
        self.stop()
        super().cleanup()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--suite',choices=['probe','functional','redis-functional','iperf','applications'],required=True)
    parser.add_argument('--tag',required=True)
    parser.add_argument('--seconds',type=int,default=10)
    parser.add_argument('--rounds',type=int,default=3)
    parser.add_argument('--smoke',action='store_true')
    parser.add_argument('--streams',type=int,choices=[1,4])
    parser.add_argument('--protocol',choices=['tcp','udp'])
    parser.add_argument('--udp-rate',default='1G')
    parser.add_argument('--modes',choices=MODES,nargs='+',default=MODES)
    args=parser.parse_args()
    options=SimpleNamespace(**vars(args),output_root=ROOT,backend='virtio_user',offloads='native',
        baseline=None,iperf=IPERF)
    lab=OffloadLab(options)
    try:
        lab.setup()
        if args.suite in ('probe','functional','redis-functional'):
            for mode in args.modes:
                backend=lab.configure(mode)
                if args.suite=='redis-functional':
                    lab.owner_regression(); lab.redis_regression()
                elif args.suite=='functional':
                    lab.options.backend='af_xdp' if mode == 'af_xdp' else 'virtio_user'
                    lab.functional()
                else:
                    lab.start('tcp',backend)
                    for size in (64,32768):
                        lab.check(f'{mode} echo {size}',[PROJECT/'build/kernel/tcp_client',SERVER_IP,'9999',
                            '-n',10,'-s',size,'-q'])
                    lab.stop()
        else:
            for round_id in range(args.rounds):
                modes=args.modes[round_id%len(args.modes):]+args.modes[:round_id%len(args.modes)]
                if args.suite=='iperf':
                    cases=[('tcp',r,p,role) for role in ('server','client') for p in (1,4) for r in (False,True)]
                    cases += [('udp',r,1,role) for role in ('server','client') for r in (False,True)]
                    if args.smoke: cases=cases[:2]
                    if args.streams: cases=[x for x in cases if x[2] == args.streams]
                    if args.protocol: cases=[x for x in cases if x[0] == args.protocol]
                    for case in cases:
                        for mode in modes: lab.network_case(mode,*case,round_id)
                else:
                    for proto,c,d in [('tcp',1,1),('tcp',16,16),('udp',1,1)]:
                        for mode in modes: lab.echo_case(mode,proto,c,d,round_id)
                    for c,d,n in [(1,1,200000),(16,16,3000000)]:
                        for operation in ('GET','SET'):
                            for mode in modes: lab.redis_case(mode,operation,c,d,n,round_id)
        assert not lab.monitor_errors,lab.monitor_errors
        print('OFFLOAD SUITE COMPLETE',args.suite,len(lab.all_results),flush=True)
    finally: lab.cleanup()


if __name__=='__main__': main()
