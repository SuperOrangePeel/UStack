"""公平性能对照工具：只改变测试配置，不修改协议栈或被测应用。

四种配置交替测试：内核默认、用户态必要兼容配置、双方关闭 offload。
记录完整回显/Redis 命中校验、实际 offload、进程及每 CPU 统计；原始结果不覆盖。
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

from examples_lab import PROJECT, SERVER_IP, CLIENT_IP, command, threads
from single_owner_lab import SingleOwnerLab, REDIS
from iperf3_lab import IperfLab, process_snapshot

ROOT = PROJECT/'build/fair'
IPERF = PROJECT/'build/iperf3'
MODES = ['kernel-native', 'ustack-compatible', 'kernel-off', 'ustack-off']
HZ = os.sysconf('SC_CLK_TCK')


def write_json(path, value):
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(value, indent=2)+'\n')
    temporary.replace(path)


def task_counters(pid):
    result = {}
    for task in Path(f'/proc/{pid}/task').iterdir():
        try:
            f = (task/'stat').read_text().rsplit(')', 1)[1].split()
            result[task.name] = [int(f[11]), int(f[12])]
        except (FileNotFoundError, ProcessLookupError):
            pass
    return result


def cpu_counters():
    result = {}
    for line in Path('/proc/stat').read_text().splitlines():
        f = line.split()
        if f and f[0].startswith('cpu') and f[0][3:].isdigit():
            result[f[0]] = list(map(int, f[1:9]))
    return result


def idle_sample(path):
    """记录同一时段的后台软中断；未绑测试核的内核线程不能当作不存在。"""
    first = dict(time=time.monotonic(), cpu=cpu_counters(), softirq=net_softirqs())
    time.sleep(2)
    last = dict(time=time.monotonic(), cpu=cpu_counters(), softirq=net_softirqs())
    write_json(path, dict(first=first, last=last))


def net_softirqs():
    return {f[0].rstrip(':'): list(map(int, f[1:]))
            for line in Path('/proc/softirqs').read_text().splitlines()[1:]
            if (f := line.split()) and f[0].rstrip(':') in ('NET_RX', 'NET_TX')}


def children():
    # Popen 的 server 与 nsenter/客户端均为本进程直接子进程；不扫描其他人的任务。
    return [int(x) for x in Path(f'/proc/{os.getpid()}/task/{os.getpid()}/children').read_text().split()]


class Sampler:
    """采样器只在 CPU0–27 运行；两端数据线程仍各固定一个核。"""
    def __init__(self, lab, path, kind):
        self.lab, self.path, self.kind = lab, path, kind
        self.samples, self.snapshots, self.errors = [], {}, []
        self.devices = None
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.collect)

    def tick(self):
        row = dict(time=time.monotonic(), cpu=cpu_counters(), softirq=net_softirqs(), processes={})
        for pid in children():
            try:
                argv = Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
                if not any(x.endswith((b'/iperf3', b'/redis-benchmark', b'/bench_net')) for x in argv):
                    continue
                if Path(os.readlink(f'/proc/{pid}/exe')).name not in ('iperf3','redis-benchmark','bench_net'):
                    continue
                role = 'server' if b'-s' in argv else 'client'
                row['processes'][role] = dict(pid=pid, tasks=task_counters(pid))
                if role not in self.snapshots:
                    snap = process_snapshot(pid)
                    cpu = 28 if role == 'server' else 31
                    assert all(t['affinity'] == [cpu] for t in snap['threads']), snap
                    if role == 'client' and self.kind != 'iperf':
                        assert not snap['libraries'], snap
                        if not snap['native_ipv4_fds']:
                            continue  # 程序刚 exec，尚未建立测试连接；下一个样本重试。
                    self.snapshots[role] = snap
            except (FileNotFoundError, ProcessLookupError):
                continue
        if self.kind == 'application' and self.lab.server is not None:
            try:
                row['processes']['server'] = dict(pid=self.lab.server.pid, tasks=task_counters(self.lab.server.pid))
            except FileNotFoundError:
                pass
        self.samples.append(row)
        if self.devices is None and set(row['processes']) == {'server', 'client'}:
            self.devices = device_state(self.lab)

    def collect(self):
        os.sched_setaffinity(0, set(range(28)))
        try:
            while not self.done.is_set():
                self.tick()
                self.done.wait(.2)
        except BaseException as error:
            self.errors.append(repr(error))

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.done.set(); self.thread.join(timeout=5)
        assert not self.thread.is_alive() and not self.errors, self.errors
        write_json(self.path, dict(samples=self.samples, snapshots=self.snapshots,
                                  devices=self.devices, errors=self.errors))

    def summary(self):
        common = [s for s in self.samples if set(s['processes']) == {'server', 'client'}]
        if len(common) < 2:
            raise RuntimeError('not enough active CPU samples: '+str(self.path))
        first, last = common[0], common[-1]
        assert 'client' in self.snapshots, self.path
        seconds = last['time']-first['time']
        result = dict(sample_seconds=seconds, processes={}, cores={}, net_softirq_delta={},
                      devices=self.devices)
        for role in ('server', 'client'):
            a, b = first['processes'][role], last['processes'][role]
            assert a['pid'] == b['pid']
            ticks = [sum(v[i]-a['tasks'][tid][i] for tid, v in b['tasks'].items() if tid in a['tasks']) for i in (0, 1)]
            result['processes'][role] = dict(user_percent=100*ticks[0]/HZ/seconds,
                system_percent=100*ticks[1]/HZ/seconds, total_percent=100*sum(ticks)/HZ/seconds)
        for name, before in first['cpu'].items():
            delta = [a-b for a, b in zip(last['cpu'][name], before)]
            total = sum(delta)
            result['cores'][name] = dict(busy_percent=100*sum(delta[i] for i in [0,1,2,5,6])/total if total else 0,
                softirq_percent=100*delta[6]/total if total else 0,
                steal_percent=100*delta[7]/total if total else 0)
        for name, before in first['softirq'].items():
            result['net_softirq_delta'][name] = [a-b for a,b in zip(last['softirq'][name],before)]
        return result


def device_state(lab):
    result = {}
    for prefix, iface in [([], 'example-s'), (lab.prefix, 'example-c')]:
        text = command(prefix+['ethtool','-k',iface],stdout=subprocess.PIPE,text=True).stdout
        features = {}
        for line in text.splitlines():
            if ': ' in line:
                key, value = line.strip().split(': ', 1)
                if value.split()[0] in ('on','off'):features[key] = value.split()[0]
        queue_state = {}
        for name in ['rx-0/rps_cpus', 'tx-0/xps_cpus', 'tx-0/xps_rxqs']:
            value = subprocess.run(prefix+['cat', '/sys/class/net/'+iface+'/queues/'+name],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
            queue_state[name] = value.stdout.strip() if value.returncode == 0 else None
        result[iface] = dict(features=features, raw=text, queues=queue_state,
            link=command(prefix+['ip','-details','link','show','dev',iface],stdout=subprocess.PIPE,text=True).stdout)
    return result


def configure(lab, mode):
    # 每次先完全退出前一个应用，让 XDP/XSK 释放，再恢复新建 veth 的正常能力。
    lab.stop()
    for prefix, iface in [([], 'example-s'), (lab.prefix, 'example-c')]:
        initial = lab.initial_devices[iface]['features']
        values = dict(tx=initial['tx-checksumming'],gso=initial['generic-segmentation-offload'],
                      tso=initial['tcp-segmentation-offload'],gro=initial['generic-receive-offload'])
        if mode.endswith('-off'):values = dict.fromkeys(values, 'off')
        elif mode == 'ustack-compatible':values.update(tx='off',tso='off')
        args = [part for key, value in values.items() for part in (key, value)]
        command(prefix+['ethtool','-K',iface,*args],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    lab.mode = mode


def initial_setup(lab, suite):
    lab.setup()
    os.sched_setaffinity(0, set(range(28)))
    os.sched_setaffinity(lab.peer.pid, set(range(28)))
    lab.initial_devices = device_state(lab)
    meta = json.loads((lab.out/'metadata.json').read_text())
    meta.update(suite=suite,modes=MODES,initial_devices=lab.initial_devices,
        iperf_binary=str(IPERF),iperf_sha256=hashlib.sha256(IPERF.read_bytes()).hexdigest(),
        iperf_version=command([IPERF,'--version'],stdout=subprocess.PIPE,text=True).stdout,
        tool_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        notes='VMware veth/AF_XDP copy; offload compatibility mode is explicitly separate from default-kernel mode')
    write_json(lab.out/'metadata.json',meta)


class Applications(SingleOwnerLab):
    def measure(self, args, label):
        path = self.out/(label+'.txt')
        with path.open('w') as output, Sampler(self,self.out/(label+'-cpu.json'),'application') as sampler:
            p = subprocess.Popen(self.prefix+['taskset','-c','31',*map(str,args)],env=self.env,
                                 stdout=output,stderr=subprocess.STDOUT)
            try:
                p.wait(timeout=180)
                assert p.returncode == 0,(label,path.read_text())
            finally:
                if p.poll() is None:p.kill();p.wait()
        snap = process_snapshot(self.server.pid)
        assert all(x['affinity']==[28] for x in snap['threads'])
        expected=[] if self.mode.startswith('kernel-') else [str(PROJECT/'libustack.so')]
        assert snap['libraries']==expected,(label,snap)
        if expected:assert not snap['native_ipv4_fds'] and snap['eventfds'],snap
        else:assert snap['native_ipv4_fds'],snap
        return path.read_text(),sampler.summary(),snap

    def run_echo(self, case, mode, round_id):
        proto,count,depth = case
        backend = 'kernel' if mode.startswith('kernel-') else 'ustack'
        configure(self,mode)
        self.address_mode('kernel',client=True)
        self.start(proto,backend)
        label=f'echo-{proto}-c{count}-p{depth}-{mode}-r{round_id}'
        devices=device_state(self)
        text,cpu,snap=self.measure([PROJECT/'build/bench_net',proto,SERVER_IP,
            9999 if proto=='tcp' else 8889,count,64,self.options.seconds,depth],label)
        item=json.loads(text)
        assert item['messages']>0
        # 丢包如实保留；错误 payload 或失败进程会使整项失败，不能冒充吞吐成功。
        item.update(label=label,workload='echo',mode=mode,round=round_id,cpu=cpu,snapshot=snap,devices=devices)
        self.results.append(item);self.save();self.stop()
        print('RESULT',label,'QPS',item['qps'],'P99-ms',item['batch_rtt_p99_ms'],'lost',item['lost'],flush=True)

    def run_redis(self, case, mode, round_id):
        operation,count,depth,requests=case
        backend='kernel' if mode.startswith('kernel-') else 'ustack'
        configure(self,mode);self.address_mode('kernel',client=True);self.start_redis(backend)
        value='x'*64;assert self.cli('SET','fair:bench',value)=='OK'
        args=[REDIS/'redis-benchmark','-h',SERVER_IP,'-p','6379','--csv','-c',count,'-P',depth,
              '-n',20000,operation,'fair:bench']+([value] if operation=='SET' else [])
        command(self.prefix+['taskset','-c','31',*map(str,args)],env=self.env,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        assert self.cli('CONFIG','RESETSTAT')=='OK'
        args[args.index('-n')+1]=requests
        label=f'redis-{operation}-c{count}-p{depth}-{mode}-r{round_id}'
        devices=device_state(self)
        text,cpu,snap=self.measure(args,label)
        rows=list(csv.reader(io.StringIO(text)))
        row=[r for r in rows if len(r)==8 and not r[0].lower().startswith('test')][-1]
        stats=self.cli('INFO','stats')
        if operation=='GET':assert f'keyspace_hits:{requests}' in stats.splitlines(),stats
        commands=self.cli('INFO','commandstats')
        assert f'cmdstat_{operation.lower()}:calls={requests},' in commands,commands
        assert self.cli('GET','fair:bench')==value
        self.results.append(dict(label=label,workload='redis',operation=operation,connections=count,
            depth=depth,payload=64,requests=requests,mode=mode,round=round_id,qps=float(row[1]),
            p99_ms=float(row[6]),cpu=cpu,snapshot=snap,devices=devices,stats=stats,commandstats=commands,
            command=list(map(str,args))))
        self.save();self.stop();print('RESULT',label,'QPS',row[1],'P99-ms',row[6],flush=True)


class Network(IperfLab):
    def run_fair(self, case, mode, round_id):
        protocol,reverse,streams,role=case
        configure(self,mode)
        backend='kernel' if mode.startswith('kernel-') else 'ustack'
        server,client=(backend,'kernel') if role=='server' else ('kernel',backend)
        # role 加入独立子目录，防止纯内核基线在两种角色间重名覆盖。
        main_out=self.out
        self.out=main_out/(f'{protocol}-r{int(reverse)}-p{streams}-role{role}-{mode}-n{round_id}')
        self.out.mkdir()
        self.results=[]
        try:
            with Sampler(self,self.out/'cpu.json','iperf') as sampler:
                # UDP 使用相同指定速率，超门槛只作为负载结果，不伪装功能通过。
                try:self.run_case(protocol,server,client,reverse=reverse,streams=streams,round_id=round_id,
                    rate='1G' if protocol=='udp' else None,length=1200)
                except AssertionError as error:
                    item=error.args[0]
                    if not isinstance(item,dict) or 'lost_percent' not in item:raise
                    item['overload']=True;self.results.append(item);self.save()
            assert len(self.results)==1,self.results
            item=self.results[0]
            item.update(mode=mode,role=role,cpu=sampler.summary(),devices=device_state(self),
                        raw_directory=str(self.out.relative_to(main_out)))
            # TCP 明确使用实际接收计数，不把 send() 接受的数据当作已交付。
            client_json=json.loads((self.out/item['output']['client']).read_text())
            item['iperf_cpu']=client_json['end'].get('cpu_utilization_percent')
            self.out=main_out
            self.all_results.append(item);write_json(self.out/'results.json',self.all_results)
            print('FAIR',mode,item['label'],f'{item["receiver_mbps"]:.2f} Mbit/s',flush=True)
        finally:
            self.out=main_out;self.results=[]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--suite',choices=['applications','iperf','pilot'],required=True)
    parser.add_argument('--tag',required=True)
    parser.add_argument('--seconds',type=int,default=10)
    parser.add_argument('--rounds',type=int,default=5)
    parser.add_argument('--modes',nargs='+',choices=MODES,default=MODES)
    args=parser.parse_args()
    assert args.tag.replace('-','').isalnum()
    options=SimpleNamespace(tag=args.tag,output_root=ROOT,backend='af_xdp',offloads='native',
        baseline=None,seconds=args.seconds,rounds=args.rounds,
        iperf=IPERF,udp_rate='1G')
    out=ROOT/args.tag
    if (out/'metadata.json').exists():raise RuntimeError('已有结果，必须使用新 tag')
    lab=Network(options) if args.suite=='iperf' else Applications(options)
    lab.all_results=[]
    try:
        initial_setup(lab,args.suite)
        echo_cases=[('tcp',1,1),('tcp',16,1),('tcp',16,16),('udp',1,1),('udp',1,16)]
        redis_cases=[(op,c,d,n) for c,d,n in [(1,1,200000),(16,16,3000000)] for op in ['GET','SET']]
        network_cases=[('tcp',r,p,'server') for p in [1,4] for r in [False,True]]
        network_cases += [('tcp',r,1,'client') for r in [False,True]]
        network_cases += [('udp',r,1,'server') for r in [False,True]]
        if args.suite=='pilot':echo_cases=[('tcp',1,1),('udp',1,16)];redis_cases=[('GET',1,1,100000)]
        plan=dict(suite=args.suite,seconds=args.seconds,rounds=args.rounds,modes=args.modes,
                  echo=echo_cases,redis=redis_cases,iperf=network_cases)
        write_json(lab.out/'plan.json',plan)
        for r in range(args.rounds):
            idle_sample(lab.out/f'idle-r{r}.json')
            modes=args.modes[r%len(args.modes):]+args.modes[:r%len(args.modes)]
            if r%2:modes=list(reversed(modes))
            if args.suite=='iperf':
                for case in network_cases:
                    for mode in modes:lab.run_fair(case,mode,r)
            else:
                for case in echo_cases:
                    for mode in modes:lab.run_echo(case,mode,r)
                for case in redis_cases:
                    for mode in modes:lab.run_redis(case,mode,r)
        count=len(lab.all_results) if args.suite=='iperf' else len(lab.results)
        print('ALL FAIR CASES COMPLETE',count,flush=True)
    finally:lab.cleanup()

if __name__=='__main__':main()
