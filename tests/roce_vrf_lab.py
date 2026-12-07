"""Soft-RoCE / DPDK RoCEv2 同链路对照。

Linux6.8 RXE 固定使用 init_net；这里使用两个专用 VRF 隔离路由，不替换内核。
RXE 绑定 VRF 主设备，veth 承担实际线上的以太网收发。只修改本工具自建网络，
udp_l3mdev_accept 临时开启并在 finally 中恢复原值。
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from examples_lab import PROJECT,command
from five_class_lab import DEPENDENCIES,Meter
from fair_bench import write_json
from iperf3_lab import process_snapshot

SERVER_IP,CLIENT_IP='198.18.26.1','198.18.26.2'
SIDES=[('s','uf5-s','uf5-vrf-s',9261,SERVER_IP),('c','uf5-c','uf5-vrf-c',9262,CLIENT_IP)]


class RoceLab:
    def __init__(self,args):
        self.args=args
        self.out=PROJECT/'results/remote-five-20261026'/args.tag
        self.out.mkdir(parents=True,exist_ok=False)
        self.env={k:v for k,v in os.environ.items() if k!='LD_PRELOAD'}
        self.env.update(LD_LIBRARY_PATH=str(DEPENDENCIES/'rdma-core-build/lib'),
            IBV_DRIVERS=str(DEPENDENCIES/'rdma-core-build/lib/librxe'))
        self.original_sysctl=None
        self.original_wq_mask=None
        self.created=[]
        self.rows=[]

    def setup(self):
        if os.readlink('/proc/self/ns/net')!=os.readlink('/proc/1/ns/net'):
            raise RuntimeError('RXE 6.8 需要 init_net；本工具不要加 unshare --net。')
        assert {28,31}.issubset(os.sched_getaffinity(0))
        os.sched_setaffinity(0,set(range(28)))
        for _,iface,vrf,table,ip in SIDES:
            assert subprocess.run(['ip','link','show',iface],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode!=0,iface
            assert subprocess.run(['ip','link','show',vrf],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode!=0,vrf
            routes=subprocess.run(['ip','-j','route','show','table',str(table)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            assert routes.returncode in (0,2) and json.loads(routes.stdout or '[]')==[],(table,routes.stdout,routes.stderr)
        for _,iface,vrf,table,ip in SIDES:
            command(['ip','link','add',vrf,'type','vrf','table',table]);self.created.append(vrf)
            command(['ip','link','set',vrf,'up'])
        command(['ip','link','add','uf5-s','type','veth','peer','name','uf5-c']);self.created.append('uf5-s')
        for index,(_,iface,vrf,table,ip) in enumerate(SIDES):
            command(['ip','link','set',iface,'master',vrf])
            command(['ip','link','set',iface,'address',f'02:00:00:26:00:0{index+1}','up'])
            command(['ip','addr','add',ip+'/32','dev',vrf])
            command(['ip','route','add','198.18.26.0/24','dev',iface,'src',ip,'table',table])
        sysctl=Path('/proc/sys/net/ipv4/udp_l3mdev_accept')
        wq_mask=Path('/sys/devices/virtual/workqueue/rxe_wq/cpumask')
        if not wq_mask.exists() and not getattr(self.args,'functional',False):
            raise RuntimeError('本轮要求 RXE WQ_SYSFS 测试模块，用于把后台工作线程也限制在 CPU28/31。')
        observed=None
        if wq_mask.exists():
            self.original_wq_mask=wq_mask.read_text()
            wq_mask.write_text('90000000')
            observed=wq_mask.read_text().strip()
            assert int(observed.replace(',',''),16)==(1<<28|1<<31),observed
        self.original_sysctl=sysctl.read_text();sysctl.write_text('1')
        metadata=dict(uname=list(os.uname()),cpu=command(['lscpu'],stdout=subprocess.PIPE,text=True).stdout,
            server_cpu=28,client_cpu=31,topology='two dedicated VRFs and one veth pair in init_net',
            sysctl_before=self.original_sysctl,sysctl_during='1',namespace_kernel_limitation='Linux6.8 RXE route/tunnel uses init_net',
            rxe_workqueue_mask_before=self.original_wq_mask,rxe_workqueue_mask_during=observed,
            rxe_module_patch='Linux v6.8 rxe_task.c: WQ_UNBOUND | WQ_SYSFS; expose affinity control only' if observed else 'stock module; functional checks only',
            rxe_test_module_sha256=hashlib.sha256((DEPENDENCIES/'rxe-cpu/rdma_rxe.ko').read_bytes()).hexdigest(),
            library_sha256=hashlib.sha256((PROJECT/'libustack.so').read_bytes()).hexdigest(),
            binary_sha256={name:hashlib.sha256((PROJECT/'build'/name).read_bytes()).hexdigest() for name in ('roce_verbs','roce_dpdk')},
            verbs_library=str(DEPENDENCIES/'rdma-core-build/lib/libibverbs.so.1.14.51.0'),
            verbs_provider=str(DEPENDENCIES/'rdma-core-build/lib/librxe-rdmav34.so'),
            note='DPDK responder implements RC READ/WRITE subset; not a general verbs provider or RDMA-CM implementation')
        write_json(self.out/'metadata.json',metadata)
        source=self.out/'source';source.mkdir()
        for name in ('roce_vrf_lab.py','roce_verbs.c','roce_dpdk.c','roce_common.h','five_class.mk'):
            shutil.copyfile(PROJECT/'tests'/name,source/name)

    def case(self,mode,operation,round_id):
        label=f'{operation}-{mode}-r{round_id}'
        out=self.out/label;out.mkdir()
        server_meta,client_meta,done=[out/x for x in ('server.json','client.json','done')]
        devices=[];processes={};files=[]
        try:
            command(['ip','-4','addr','flush','dev','uf5-vrf-s'])
            # 删除地址也会撤销依赖该 preferred source 的路由；每次显式重建。
            subprocess.run(['ip','route','del','198.18.26.0/24','table','9261'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            if mode=='kernel':
                command(['ip','addr','add',SERVER_IP+'/32','dev','uf5-vrf-s'])
                command(['ip','route','add','198.18.26.0/24','dev','uf5-s','src',SERVER_IP,'table','9261'])
            for dev,netdev in [('five-vc','uf5-vrf-c')]+([('five-vs','uf5-vrf-s')] if mode=='kernel' else []):
                command(['rdma','link','add',dev,'type','rxe','netdev',netdev]);devices.append(dev)
            for iface in ('uf5-s','uf5-c'):
                (out/(iface+'-offloads.txt')).write_text(command(['ethtool','-k',iface],stdout=subprocess.PIPE,text=True).stdout)
            (out/'routes.txt').write_text(command(['ip','route','show','table','all'],stdout=subprocess.PIPE,text=True).stdout)
            verb=PROJECT/'build/roce_verbs'
            server=[verb,'server','five-vs',SERVER_IP,server_meta,client_meta,done,operation,self.args.bytes] if mode=='kernel' else [
                PROJECT/'build/roce_dpdk','uf5-s','28',SERVER_IP,CLIENT_IP,server_meta,client_meta,done,operation]
            client=[verb,'client','five-vc',CLIENT_IP,client_meta,server_meta,done,operation,self.args.bytes]
            snapshots={}
            for role,args,cpu in [('server',server,28),('client',client,31)]:
                output=(out/(role+'-result.json')).open('w');error=(out/(role+'.stderr')).open('w');files.extend([output,error])
                processes[role]=subprocess.Popen(['taskset','-c',str(cpu),*map(str,args)],env=self.env,stdout=output,stderr=error)
            with Meter(out/'cpu-samples.json',processes) as meter:
                deadline=time.monotonic()+300
                while processes['client'].poll() is None:
                    if time.monotonic()>deadline:raise TimeoutError('RDMA transfer timeout')
                    if server_meta.exists() and len(snapshots)<2:
                        for role,p in processes.items():
                            if role not in snapshots:
                                try:snapshots[role]=process_snapshot(p.pid)
                                except (FileNotFoundError,ProcessLookupError):pass
                    time.sleep(.02)
                statistics=command(['rdma','statistic','show'],stdout=subprocess.PIPE,text=True).stdout
                (out/'rdma-statistics.txt').write_text(statistics)
                assert processes['client'].returncode==0,(out/'client.stderr').read_text()
                processes['server'].wait(timeout=15)
                assert processes['server'].returncode==0,(out/'server.stderr').read_text()
            for f in files:f.flush()
            item=json.loads((out/'client-result.json').read_text())
            responder=json.loads((out/'server-result.json').read_text())
            assert item['payload_verified'] and item['standard_verbs'] and responder['server_payload_verified']
            assert item['bytes']==self.args.bytes
            if mode=='dpdk':assert responder['bad_icrc']==0,responder
            item.update(mode=mode,round=round_id,workload='rdma',label=label,responder=responder,cpu=meter.summary(),
                snapshots=snapshots,server_command=list(map(str,server)),client_command=list(map(str,client)),
                raw_directory=out.name,wire_protocol='RoCEv2 RC / standard Linux RXE requester',
                control_path='shared QP/MR metadata; test payload only through RDMA WRs')
            self.rows.append(item);write_json(self.out/'results.json',self.rows)
            print('RESULT',label,item['mib_per_s'],'MiB/s',flush=True)
        finally:
            for p in processes.values():
                if p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()
            for f in files:f.close()
            for dev in reversed(devices):
                subprocess.run(['rdma','link','delete',dev],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)

    def cleanup(self):
        for interface in reversed(self.created):
            subprocess.run(['ip','link','del',interface],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        if self.original_sysctl is not None:
            Path('/proc/sys/net/ipv4/udp_l3mdev_accept').write_text(self.original_sysctl)
        if self.original_wq_mask is not None:
            Path('/sys/devices/virtual/workqueue/rxe_wq/cpumask').write_text(self.original_wq_mask)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tag',required=True)
    parser.add_argument('--rounds',type=int,default=3)
    parser.add_argument('--bytes',type=int,default=1073741824)
    args=parser.parse_args()
    lab=RoceLab(args)
    try:
        lab.setup()
        for r in range(args.rounds):
            for op in ('write','read'):
                for mode in (['kernel','dpdk'] if r%2==0 else ['dpdk','kernel']):lab.case(mode,op,r)
        write_json(lab.out/'complete.json',dict(results=len(lab.rows),failures=[]))
        print('RDMA SUITE COMPLETE',len(lab.rows),flush=True)
    finally:lab.cleanup()


if __name__=='__main__':main()
