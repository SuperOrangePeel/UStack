"""真实 verbs/RoCEv2 负例：错误 rkey、越界 READ、损坏 ICRC。
控制面故意修改 MR 元数据；数据请求仍由标准 RXE 产生，不模拟 completion。
"""
import json
from pathlib import Path
import socket
import struct
import subprocess
import time
from types import SimpleNamespace
import argparse

from roce_vrf_lab import RoceLab,SERVER_IP,CLIENT_IP
from examples_lab import PROJECT,command
from fair_bench import write_json


def bad_crc_frame(meta):
    body=struct.pack('!BBHII',12,0,0xffff,meta['qpn'],0)
    body+=struct.pack('!QII',meta['address'],meta['rkey'],65536)+b'\0'*4
    udp=struct.pack('!HHHH',49152,4791,len(body)+8,0)
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,len(body)+28,0,0x4000,64,17,0,
        socket.inet_aton(CLIENT_IP),socket.inet_aton(SERVER_IP))
    total=sum(struct.unpack('!10H',ip))
    while total>>16:total=(total&65535)+(total>>16)
    ip=ip[:10]+struct.pack('!H',(~total)&65535)+ip[12:]
    return bytes.fromhex('0200002600010200002600020800')+ip+udp+body


def case(lab,mode,damage):
    out=lab.out/(mode+'-'+damage);out.mkdir()
    processes=[];files=[];devices=[]
    try:
        command(['ip','-4','addr','flush','dev','uf5-vrf-s'])
        subprocess.run(['ip','route','del','198.18.26.0/24','table','9261'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        if mode=='kernel':
            command(['ip','addr','add',SERVER_IP+'/32','dev','uf5-vrf-s'])
            command(['ip','route','add','198.18.26.0/24','dev','uf5-s','src',SERVER_IP,'table','9261'])
        for dev,netdev in [('five-vc','uf5-vrf-c')]+([('five-vs','uf5-vrf-s')] if mode=='kernel' else []):
            command(['rdma','link','add',dev,'type','rxe','netdev',netdev]);devices.append(dev)
        real=out/'real-server.json';published=out/'published-server.json';client_meta=out/'client-meta.json';done=out/'done'
        verb=PROJECT/'build/roce_verbs'
        server=[verb,'server','five-vs',SERVER_IP,real,client_meta,done,'read',1048576] if mode=='kernel' else [
            PROJECT/'build/roce_dpdk','uf5-s','28',SERVER_IP,CLIENT_IP,real,client_meta,done,'read']
        client=[verb,'client','five-vc',CLIENT_IP,client_meta,published,done,'read',1048576]
        for role,args,cpu in [('server',server,28),('client',client,31)]:
            output=(out/(role+'.json')).open('w');error=(out/(role+'.stderr')).open('w');files.extend([output,error])
            processes.append(subprocess.Popen(['taskset','-c',str(cpu),*map(str,args)],env=lab.env,stdout=output,stderr=error))
        deadline=time.monotonic()+20
        while not real.exists():
            assert all(p.poll() is None for p in processes)
            if time.monotonic()>deadline:raise TimeoutError('MR exchange timeout')
            time.sleep(.01)
        meta=json.loads(real.read_text())
        if damage=='bad-rkey':meta['rkey']^=1
        elif damage=='out-of-bounds':meta['address']+=65536
        else:
            with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x0800)) as raw:
                raw.bind(('uf5-c',0));raw.send(bad_crc_frame(meta))
            time.sleep(.05)
        temporary=out/'published-server.tmp'
        temporary.write_text(json.dumps(meta,separators=(',',':'))+'\n')
        temporary.replace(published)
        processes[1].wait(timeout=30)
        if damage=='bad-icrc':assert processes[1].returncode==0,(out/'client.stderr').read_text()
        else:
            assert processes[1].returncode==1 and 'remote access error' in (out/'client.stderr').read_text().lower()
            done.write_text('intentional access denial verified\n')
        processes[0].wait(timeout=5)
        assert processes[0].returncode==0,(out/'server.stderr').read_text()
        for f in files:f.flush()
        responder=json.loads((out/'server.json').read_text())
        assert responder['server_payload_verified']
        if mode=='dpdk':
            assert responder['bad_icrc']==(1 if damage=='bad-icrc' else 0),responder
            if damage!='bad-icrc':assert responder['read_bytes']==responder['write_bytes']==0,responder
        return dict(mode=mode,test=damage,passed=True,client_returncode=processes[1].returncode,
            observed='valid read succeeds after corrupt ICRC discarded' if damage=='bad-icrc' else 'standard IBV_WC_REM_ACCESS_ERR',
            responder=responder)
    finally:
        for p in processes:
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=3)
                except subprocess.TimeoutExpired:p.kill();p.wait()
        for f in files:f.close()
        for dev in reversed(devices):subprocess.run(['rdma','link','delete',dev],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--tag',required=True);args=parser.parse_args()
    lab=RoceLab(SimpleNamespace(tag=args.tag,bytes=1048576,rounds=1,functional=True))
    checks=[]
    try:
        lab.setup()
        for mode in ('kernel','dpdk'):
            for damage in ('bad-rkey','out-of-bounds'):
                checks.append(case(lab,mode,damage));print('PASS',mode,damage,flush=True)
        checks.append(case(lab,'dpdk','bad-icrc'));print('PASS dpdk bad-icrc',flush=True)
        write_json(lab.out/'checks.json',checks)
    finally:lab.cleanup()


if __name__=='__main__':main()
