"""优化实验入口：复用五类测试的完整性校验，明确记录后端与 CPU 预算。"""
import argparse
import json
import subprocess
from types import SimpleNamespace
from pathlib import Path
from examples_lab import PROJECT, Lab, SERVER_IP, CLIENT_IP, command
from five_class_lab import FiveLab
from fair_bench import IPERF, write_json, device_state


class OptimizeLab(FiveLab):
    def setup(self):
        super().setup()
        if self.options.direct_veth:
            # 所有被测端直接接同一对 veth；隔离保留的 bridge/TAP 不进入数据路径。
            for prefix, interface in [([], 'example-s'), (self.prefix, 'example-c')]:
                command(prefix+['ip', 'link', 'set', interface, 'nomaster'])
            self.initial_devices = device_state(self)
            path = self.out/'experiment.json'
            experiment = json.loads(path.read_text())
            experiment['topology'] = 'direct veth pair; no bridge/TAP in data path; native IP on veth'
            experiment['fairness'] = 'same direct veth, MTU1500, native peer, two-CPU budget; native offloads retained'
            write_json(path, experiment)

    def address_mode(self, backend, client=False):
        if not self.options.direct_veth:
            return super().address_mode(backend, client)
        prefix = self.prefix if client else []
        interface = 'example-c' if client else 'example-s'
        for iface in (interface, 'offload-br'):
            command(prefix+['ip', '-4', 'addr', 'flush', 'dev', iface])
        if backend == 'kernel':
            command(prefix+['ip', 'addr', 'add', (CLIENT_IP if client else SERVER_IP)+'/24', 'dev', interface])
        command(prefix+['ip', 'neigh', 'flush', 'dev', interface], stdout=subprocess.DEVNULL)

    def check(self, name, args, **kwargs):
        if self.options.direct_veth:
            return Lab.check(self, name, args, **kwargs)
        return super().check(name, args, **kwargs)

    def run_case(self, *args, **kwargs):
        # 相同负载测试显式使用相同 pacing 周期；不改不限速正式组的默认行为。
        if args and args[0] == 'udp' and self.options.udp_pacing_us:
            kwargs['extra'] = ('--pacing-timer', str(self.options.udp_pacing_us))
        return super().run_case(*args, **kwargs)

    def run_directory(self, role):
        path = super().run_directory(role)
        if self.selection == "packet-gso":
            config = path/"ustack.conf"
            config.write_text(config.read_text().replace("backend = af_xdp", "backend = packet_gso").replace("offload = 0", "offload = 1"))
        return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tag', required=True)
    parser.add_argument('--output-root', type=Path, default=PROJECT/'results/optimize-20261028')
    parser.add_argument('--suite', choices=['tcp', 'udp', 'redis', 'apps', 'all', 'functional'], required=True)
    parser.add_argument('--modes', nargs='+', choices=['kernel', 'af_xdp', 'virtio-on', 'packet-gso'],
                        default=['kernel', 'af_xdp', 'packet-gso'])
    parser.add_argument('--role', choices=['server', 'client'])
    parser.add_argument('--selected', action='store_true')
    parser.add_argument('--direct-veth', action='store_true', help='Both endpoints use veth directly, with no bridge traversal')
    parser.add_argument('--seconds', type=int, default=5)
    parser.add_argument('--rounds', type=int, default=3)
    parser.add_argument('--udp-rate', default='0')
    parser.add_argument('--udp-pacing-us', type=int)
    args = parser.parse_args()
    args.output_root = args.output_root.resolve()
    if args.udp_pacing_us is not None and args.udp_pacing_us <= 0:
        parser.error('--udp-pacing-us must be positive')
    if args.direct_veth and not args.selected and any(mode.startswith('virtio-') for mode in args.modes):
        parser.error('--direct-veth cannot be combined with virtio, which requires the TAP bridge')
    options = SimpleNamespace(**vars(args),
        backend='af_xdp', offloads='native', iperf=IPERF, baseline=None, fail_fast=True)
    lab = OptimizeLab(options)
    try:
        lab.setup()
        if args.suite == 'functional':
            for mode in args.modes:
                lab.configure(mode)
                lab.options.backend = 'af_xdp'  # 两种直发后端均只在原生对端出口施加 netem。
                lab.functional()
            print('FUNCTIONAL COMPLETE', len(lab.checks), flush=True)
            return
        write_json(lab.out/'selection.json', dict(selected=args.selected,
            rule='TCP bulk uses packet-gso; UDP/Redis/Nginx/QUIC use af_xdp' if args.selected else 'all requested modes'))
        for r in range(args.rounds):
            def modes_for(kind):
                chosen = ['kernel', 'packet-gso' if kind == 'tcp' else 'af_xdp'] if args.selected else args.modes
                return chosen[r % len(chosen):] + chosen[:r % len(chosen)]
            if args.suite in ('tcp', 'udp', 'all'):
                for proto in (['tcp', 'udp'] if args.suite == 'all' else [args.suite]):
                    for role in ('server', 'client'):
                        if args.role and role != args.role: continue
                        for mode in modes_for(proto):
                            lab.network_case(mode, proto, False, 1, role, r)
            if args.suite in ('redis', 'all'):
                for c, p, n in [(1, 1, 60000), (16, 16, 3000000)]:
                    for op in ('GET', 'SET'):
                        for mode in modes_for('redis'):
                            lab.redis_case(mode, op, c, p, n, r)
            if args.suite in ('apps', 'all'):
                for kind in ('nginx', 'quic'):
                    for c in (1, 16):
                        for mode in modes_for(kind):
                            lab.application(mode, kind, c, r)
                        if kind == 'nginx' and 'kernel' in modes_for(kind):
                            lab.application('kernel-epoll', kind, c, r)
        write_json(lab.out/'complete.json', dict(results=len(lab.all_results), failures=lab.failures))
        print('OPTIMIZE SUITE COMPLETE', len(lab.all_results), flush=True)
    finally:
        lab.cleanup()


if __name__ == '__main__':
    main()
