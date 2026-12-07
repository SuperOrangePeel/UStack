"""五类应用对照测试工具（基于匿名 network namespace 隔离运行）。

测试工具负责启动、CPU/设备证据和完整性校验；协议实现独立于本文件。
内核保留新建 veth 的正常卸载，AF_XDP 关闭两端 TX/TSO 以兼容软件校验和路径。
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import shutil
import subprocess
import threading
import time
from types import SimpleNamespace

from examples_lab import PROJECT, SERVER_IP, CLIENT_IP, command
from offload_lab import OffloadLab, digest
from iperf3_lab import process_snapshot
from fair_bench import cpu_counters, write_json, IPERF

DEPENDENCIES = PROJECT/'build/five-class-deps'
PYTHON = DEPENDENCIES/'venv/bin/python'


class Meter:
    """只采样本工具启动的两端进程；采样线程不占 CPU28/31。"""
    def __init__(self, path, processes):
        self.path, self.processes = path, processes
        self.samples = []
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.collect)

    def collect(self):
        os.sched_setaffinity(0, set(range(28)))
        while not self.done.is_set():
            sample = dict(time=time.monotonic(), cores=cpu_counters(), processes={})
            for role, process in self.processes.items():
                try:
                    fields=Path(f'/proc/{process.pid}/stat').read_text().rsplit(')',1)[1].split()
                    sample['processes'][role] = dict(pid=process.pid,ticks=int(fields[11])+int(fields[12]))
                except (FileNotFoundError,ProcessLookupError):
                    pass
            self.samples.append(sample)
            self.done.wait(.1)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *unused):
        self.done.set();self.thread.join(3)
        assert not self.thread.is_alive()
        write_json(self.path,self.samples)

    def summary(self):
        result = dict(processes={},cores={},includes_application_warmup=True)
        for role in self.processes:
            rows=[x for x in self.samples if role in x['processes']]
            if len(rows)<2: continue
            first,last=rows[0],rows[-1]
            seconds=last['time']-first['time']
            ticks=last['processes'][role]['ticks']-first['processes'][role]['ticks']
            result['processes'][role]=dict(total_percent=ticks/os.sysconf('SC_CLK_TCK')/seconds*100,
                sample_seconds=seconds)
        if len(self.samples)>1:
            for cpu in ('cpu28','cpu31'):
                delta=[b-a for a,b in zip(self.samples[0]['cores'][cpu],self.samples[-1]['cores'][cpu])]
                total=sum(delta)
                result['cores'][cpu]=dict(busy_percent=100*sum(delta[i] for i in (0,1,2,5,6))/total if total else 0,
                    softirq_percent=100*delta[6]/total if total else 0,steal_percent=100*delta[7]/total if total else 0)
        return result


class FiveLab(OffloadLab):
    def setup(self):
        super().setup()
        self.artifacts=self.out/'artifacts';self.artifacts.mkdir()
        self.cert=self.artifacts/'certificate.pem'
        self.key=self.artifacts/'private-key.pem'
        command(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','14',
            '-keyout',self.key,'-out',self.cert,'-subj','/CN='+SERVER_IP,
            '-addext','subjectAltName=IP:'+SERVER_IP],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        self.body=bytes((i*7+11)%251 for i in range(1024))
        www=self.artifacts/'www';www.mkdir();(www/'payload').write_bytes(self.body)
        versions=dict(nginx=command([DEPENDENCIES/'nginx-binary','-V'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True).stdout,
            python=command([PYTHON,'-c','import aioquic; print(aioquic.__version__)'],stdout=subprocess.PIPE,text=True).stdout,
            dependency_freeze=command([DEPENDENCIES/'venv/bin/pip','freeze'],stdout=subprocess.PIPE,text=True).stdout)
        write_json(self.out/'versions.json',versions)
        source=self.artifacts/'source';source.mkdir()
        for name in ['five_class_lab.py','quic_http.py','bench_http.c','roce_verbs.c','roce_dpdk.c','roce_common.h','five_class.mk']:
            shutil.copyfile(PROJECT/'tests'/name,source/name)
        write_json(self.out/'source-sha256.json',{p.name:digest(p) for p in source.iterdir()})
        self.failures=[]
        self.application_kind=None

    def stop(self):
        # 当前纯 managed poll(-1) 不提供信号中断；停止 Nginx 后用对端连接唤醒。
        # 唤醒发生在测量结束后，不进入 QPS 区间；保留这个兼容性限制供报告说明。
        if self.server is not None and self.server.poll() is None and getattr(self,'application_kind',None)=='nginx':
            self.server.terminate()
            subprocess.run(self.prefix+['taskset','-c','31','python3','-c',
                'import socket; s=socket.socket(); s.settimeout(2); s.connect(("'+SERVER_IP+'",8080)); s.close()'],
                env=self.env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=4)
        super().stop()

    def run_case(self, *args, **kwargs):
        # iperf 的正式统计排除一秒预热；保存原始 JSON 后重新按非 omitted 区间核算字节。
        kwargs['extra']=('-O','1')+tuple(kwargs.get('extra', ()))
        try:
            result=super().run_case(*args,**kwargs)
        except AssertionError as error:
            item=error.args[0] if error.args else None
            if not isinstance(item,dict) or 'lost_percent' not in item:raise
            # UDP 不限速实验允许过载；丢包率属于结果，不丢弃这类样本。
            item['overload']=True
            self.results.append(item)
            result=None
        item=self.results[-1]
        role='client' if item['reverse'] else 'server'
        data=json.loads((self.out/item['output'][role]).read_text())
        intervals=[x['sum'] for x in data['intervals'] if not x['sum'].get('omitted',False)]
        assert intervals
        received=sum(x['bytes'] for x in intervals)
        duration=sum(x['end']-x['start'] for x in intervals)
        item.update(received_bytes=received,receiver_seconds=duration,receiver_mbps=received*8/duration/1e6,
            warmup_seconds=1,measurement_omitted_intervals_excluded=True)
        self.save()
        return result

    def application(self, mode, kind, concurrency, round_id):
        backend=self.configure('kernel' if mode=='kernel-epoll' else mode)
        self.address_mode(backend)
        label=f'{kind}-c{concurrency}-{mode}-r{round_id}'
        directory=self.out/label;directory.mkdir()
        ready=directory/'ready'
        run=self.run_directory('server')
        env=dict(self.env)
        if backend!='kernel': env['LD_PRELOAD']=str(PROJECT/'libustack.so')
        if kind=='nginx':
            configuration=directory/'nginx.conf'
            method='epoll' if mode=='kernel-epoll' else 'poll'
            configuration.write_text(f'''daemon off;
master_process off;
worker_processes 1;
pid {directory}/nginx.pid;
error_log {directory}/error.log warn;
events {{ worker_connections 1024; use {method}; accept_mutex off; }}
http {{
  access_log off;
  sendfile off;
  tcp_nopush off;
  keepalive_timeout 60;
  keepalive_requests 100000000;
  server {{ listen {SERVER_IP}:8080; root {self.artifacts}/www; }}
}}
''')
            server=[DEPENDENCIES/'nginx-binary','-p',directory,'-c',configuration]
            client=[PROJECT/'build/bench_http',SERVER_IP,8080,concurrency,self.options.seconds,1]
        else:
            server=[PYTHON,PROJECT/'tests/quic_http.py','server','--host',SERVER_IP,
                '--certificate',self.cert,'--private-key',self.key,'--ready-file',ready]
            client=[PYTHON,PROJECT/'tests/quic_http.py','client','--host',SERVER_IP,
                '--certificate',self.cert,'--concurrency',concurrency,'--seconds',self.options.seconds]
        self.log_path=directory/'server.log'
        self.application_kind=kind
        output=self.log_path.open('w')
        self.server=subprocess.Popen(['taskset','-c','28',*map(str,server)],cwd=run,env=env,stdout=output,stderr=subprocess.STDOUT)
        try:
            deadline=time.monotonic()+15
            while time.monotonic()<deadline:
                assert self.server.poll() is None,self.log_path.read_text()
                if kind=='quic' and ready.exists(): break
                if kind=='nginx':
                    snap=process_snapshot(self.server.pid)
                    if (snap['native_ipv4_fds'] if backend=='kernel' else snap['eventfds']):
                        time.sleep(.2);break
                time.sleep(.05)
            else: raise RuntimeError('Server not ready: '+self.log_path.read_text())
            snapshot=process_snapshot(self.server.pid)
            assert all(t['affinity']==[28] for t in snapshot['threads']),snapshot
            assert bool(snapshot['libraries'])==(backend!='kernel'),snapshot
            if backend!='kernel': assert snapshot['eventfds'] and not snapshot['native_ipv4_fds'],snapshot
            with (directory/'client.json').open('w') as out,(directory/'client.stderr').open('w') as err:
                peer=subprocess.Popen(self.prefix+['taskset','-c','31',*map(str,client)],cwd=self.run_directory('client'),
                    env=self.env,stdout=out,stderr=err)
                with Meter(directory/'cpu-samples.json',dict(server=self.server,client=peer)) as meter:
                    try: peer.wait(timeout=self.options.seconds+40)
                    finally:
                        if peer.poll() is None: peer.kill();peer.wait()
                assert peer.returncode==0, (directory/'client.stderr').read_text()
            item=json.loads((directory/'client.json').read_text())
            assert item['requests']>0 and item['errors']==0 and item['full_payload_verified'],item
            item.update(workload=kind,mode=mode,round=round_id,label=label,cpu=meter.summary(),snapshot=snapshot,
                server_command=list(map(str,server)),client_command=list(map(str,client)),devices=self.snapshot_devices(),
                body_sha256=hashlib.sha256(self.body).hexdigest(),raw_directory=directory.name)
            self.all_results.append(item);write_json(self.out/'results.json',self.all_results)
            print('RESULT',label,item['qps'],'QPS',flush=True)
        finally:
            self.stop();output.close();self.application_kind=None

    def guarded(self, description, fn):
        try: fn()
        except Exception as error:
            self.failures.append(dict(case=description,error=repr(error)))
            write_json(self.out/'failures.json',self.failures)
            print('FAILED',description,repr(error),flush=True)
            self.stop()
            if self.options.fail_fast: raise

    def rdma_case(self,mode,operation,round_id):
        backend=self.configure(mode)
        self.address_mode(backend)
        label=f'rdma-{operation}-{mode}-r{round_id}'
        directory=self.out/label;directory.mkdir()
        server_device,client_device='five-rxe-s','five-rxe-c'
        peer_prefix=self.prefix
        devices=[]
        processes={};files=[]
        rdma_env=dict(self.env,LD_LIBRARY_PATH=str(DEPENDENCIES/'rdma-core-build/lib'),
            IBV_DRIVERS=str(DEPENDENCIES/'rdma-core-build/lib/librxe'))
        try:
            # RXE 直接绑定 veth；两种 responder 使用同一对 veth，避免 bridge 设备的 RXE 路由差异。
            for prefix,iface,ip in [([], 'example-s',SERVER_IP),(peer_prefix,'example-c',CLIENT_IP)]:
                command(prefix+['ip','link','set',iface,'nomaster'])
                for netdev in (iface,'offload-br'):
                    command(prefix+['ip','-4','addr','flush','dev',netdev])
                if prefix or backend=='kernel':command(prefix+['ip','addr','add',ip+'/24','dev',iface])
            # 对端始终使用 Linux RXE；仅 responder 在内核 RXE 与 DPDK RC 实现之间切换。
            command(peer_prefix+['rdma','link','add',client_device,'type','rxe','netdev','example-c'])
            devices.append((peer_prefix,client_device))
            if backend=='kernel':
                command(['rdma','link','add',server_device,'type','rxe','netdev','example-s'])
                devices.append(([],server_device))
            write_json(directory/'rdma-links.json',{
                'server':command(['rdma','link','show'],stdout=subprocess.PIPE,text=True).stdout,
                'client':command(peer_prefix+['rdma','link','show'],stdout=subprocess.PIPE,text=True).stdout})
            server_meta,client_meta,done=[directory/name for name in ('server.json','client.json','done')]
            verb=PROJECT/'build/roce_verbs'
            client=[verb,'client',client_device,CLIENT_IP,client_meta,server_meta,done,operation,self.options.rdma_bytes]
            if backend=='kernel':
                server=[verb,'server',server_device,SERVER_IP,server_meta,client_meta,done,operation,self.options.rdma_bytes]
            else:
                server=[PROJECT/'build/roce_dpdk','example-s','28',SERVER_IP,CLIENT_IP,server_meta,client_meta,done,operation]
            for role,args,prefix,cpu in [('server',server,[],28),('client',client,peer_prefix,31)]:
                output=(directory/(role+'-result.json')).open('w');error=(directory/(role+'.stderr')).open('w')
                files.extend([output,error])
                processes[role]=subprocess.Popen(prefix+['taskset','-c',str(cpu),*map(str,args)],
                    env=rdma_env,stdout=output,stderr=error,cwd=self.run_directory(role))
            with Meter(directory/'cpu-samples.json',processes) as meter:
                processes['client'].wait(timeout=300)
                for role,prefix in [('server',[]),('client',peer_prefix)]:
                    statistics=subprocess.run(prefix+['rdma','statistic','show'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
                    (directory/(role+'-rdma-statistics.txt')).write_text(statistics.stdout)
                assert processes['client'].returncode==0,(directory/'client.stderr').read_text()
                processes['server'].wait(timeout=15)
                assert processes['server'].returncode==0,(directory/'server.stderr').read_text()
            for f in files:f.flush()
            item=json.loads((directory/'client-result.json').read_text())
            server_item=json.loads((directory/'server-result.json').read_text())
            assert item['payload_verified'] and server_item['server_payload_verified']
            assert item['bytes']==self.options.rdma_bytes and item['standard_verbs']
            item.update(workload='rdma',mode=mode,round=round_id,label=label,cpu=meter.summary(),
                responder=server_item,server_command=list(map(str,server)),client_command=list(map(str,client)),
                devices=self.snapshot_devices(),raw_directory=directory.name,
                control_path='shared QP/MR metadata files; no test payload in control path',
                wire_protocol='RoCEv2 IPv4 RC with ICRC; standard Soft-RoCE verbs requester',
                completion_checks=True,server_role_only_varies=True)
            self.all_results.append(item);write_json(self.out/'results.json',self.all_results)
            print('RESULT',label,item['mib_per_s'],'MiB/s',flush=True)
        finally:
            for p in processes.values():
                if p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()
            for f in files:f.close()
            for prefix,device in reversed(devices):
                subprocess.run(prefix+['rdma','link','delete',device],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            for prefix,iface in [([], 'example-s'),(peer_prefix,'example-c')]:
                subprocess.run(prefix+['ip','-4','addr','flush','dev',iface],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
                subprocess.run(prefix+['ip','link','set',iface,'master','offload-br'],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tag',required=True)
    parser.add_argument('--suite',choices=['applications','iperf','redis','rdma','standard','all'],default='all')
    parser.add_argument('--seconds',type=int,default=5)
    parser.add_argument('--rounds',type=int,default=3)
    parser.add_argument('--smoke',action='store_true')
    parser.add_argument('--fail-fast',action='store_true')
    parser.add_argument('--rdma-bytes',type=int,default=1073741824)
    parser.add_argument('--udp-rate',default='100M')
    parser.add_argument('--protocol',choices=['tcp','udp'])
    args=parser.parse_args()
    options=SimpleNamespace(**vars(args),output_root=PROJECT/'results/remote-five-20261026',
        backend='af_xdp',offloads='native',modes=['kernel','af_xdp'],iperf=IPERF,baseline=None)
    lab=FiveLab(options)
    try:
        lab.setup()
        for round_id in range(args.rounds):
            modes=options.modes if round_id%2==0 else list(reversed(options.modes))
            if args.suite in ('redis','standard','all'):
                for c,p,n in ([(1,1,60000)] if args.smoke else [(1,1,60000),(16,16,3000000)]):
                    for op in ('GET','SET'):
                        for mode in modes:
                            lab.guarded(f'redis-{op}-{c}-{p}-{mode}-{round_id}',
                                lambda:lab.redis_case(mode,op,c,p,n,round_id))
            if args.suite in ('iperf','standard','all'):
                for role in ('server','client'):
                    for proto in ('tcp','udp'):
                        if args.protocol and proto!=args.protocol:continue
                        for mode in modes:
                            lab.guarded(f'iperf-{role}-{proto}-{mode}-{round_id}',
                                lambda:lab.network_case(mode,proto,False,1,role,round_id))
            if args.suite in ('applications','standard','all'):
                for kind in ('nginx','quic'):
                    for c in ([1] if args.smoke else [1,16]):
                        for mode in modes:
                            lab.guarded(f'{kind}-{c}-{mode}-{round_id}',lambda:lab.application(mode,kind,c,round_id))
                        if kind=='nginx' and not args.smoke:
                            lab.guarded(f'nginx-{c}-kernel-epoll-{round_id}',lambda:lab.application('kernel-epoll',kind,c,round_id))
            if args.suite in ('rdma','all'):
                for op in ('write','read'):
                    for mode in modes:
                        lab.guarded(f'rdma-{op}-{mode}-{round_id}',lambda:lab.rdma_case(mode,op,round_id))
        write_json(lab.out/'complete.json',dict(results=len(lab.all_results),failures=lab.failures))
        print('SUITE COMPLETE',len(lab.all_results),'results',len(lab.failures),'failures',flush=True)
    finally:
        lab.cleanup()


if __name__=='__main__':main()
