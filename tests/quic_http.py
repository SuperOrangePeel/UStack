"""真实 HTTP/3 / QUIC 小型服务与压测器。

aioquic 负责 TLS1.3、QUIC 可靠传输及 HTTP/3；本文件只实现固定正文响应、
同一连接上的请求并发和完整正文校验。内核/DPDK 两组运行同一文件与同一证书。
"""
import argparse
import asyncio
import hashlib
import json
import signal
import time
from pathlib import Path

from aioquic.asyncio import QuicConnectionProtocol, connect, serve
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted

BODY = bytes((i * 7 + 11) % 251 for i in range(1024))


class HttpProtocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.pending = {}
        self.negotiated = None

    def quic_event_received(self, event):
        if isinstance(event, HandshakeCompleted):
            self.negotiated = event.alpn_protocol
        if isinstance(event, ConnectionTerminated):
            for state in self.pending.values():
                if not state['future'].done():
                    state['future'].set_exception(ConnectionError(str(event)))
        for item in self.http.handle_event(event):
            if self._quic.configuration.is_client:
                state = self.pending.get(item.stream_id)
                if state is None:
                    continue
                if isinstance(item, HeadersReceived):
                    state['headers'].update(item.headers)
                elif isinstance(item, DataReceived):
                    state['body'].extend(item.data)
                if getattr(item, 'stream_ended', False):
                    state['future'].set_result((state['headers'], bytes(state['body'])))
            elif isinstance(item, HeadersReceived) and item.stream_ended:
                request = dict(item.headers)
                valid = request.get(b':method') == b'GET' and request.get(b':path') == b'/payload'
                data = BODY if valid else b'not found'
                self.http.send_headers(item.stream_id, [(b':status', b'200' if valid else b'404'),
                    (b'content-length', str(len(data)).encode()), (b'content-type', b'application/octet-stream')])
                self.http.send_data(item.stream_id, data, end_stream=True)
                self.transmit()

    async def get(self, authority):
        stream = self._quic.get_next_available_stream_id()
        future = asyncio.get_running_loop().create_future()
        self.pending[stream] = dict(future=future, headers={}, body=bytearray())
        try:
            self.http.send_headers(stream, [(b':method', b'GET'), (b':scheme', b'https'),
                (b':authority', authority.encode()), (b':path', b'/payload')], end_stream=True)
            self.transmit()
            headers, body = await asyncio.wait_for(future, 15)
            if headers.get(b':status') != b'200' or body != BODY:
                raise RuntimeError('HTTP/3 status or full payload verification failed')
        finally:
            self.pending.pop(stream, None)


async def server(args):
    configuration = QuicConfiguration(is_client=False, alpn_protocols=['h3'], max_datagram_size=1200)
    configuration.load_cert_chain(args.certificate, args.private_key)
    transport = await serve(args.host, args.port, configuration=configuration, create_protocol=HttpProtocol)
    print(json.dumps(dict(ready=True, protocol='HTTP/3', alpn='h3', bytes=len(BODY))), flush=True)
    if args.ready_file:
        Path(args.ready_file).write_text('ready\n')
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    await stop.wait()
    transport.close()


async def client(args):
    configuration = QuicConfiguration(is_client=True, alpn_protocols=['h3'], max_datagram_size=1200)
    configuration.load_verify_locations(args.certificate)
    async with connect(args.host, args.port, configuration=configuration, create_protocol=HttpProtocol) as protocol:
        assert protocol.negotiated == 'h3', protocol.negotiated
        warm_end = time.monotonic() + args.warmup
        deadline = warm_end + args.seconds
        samples = []

        async def worker():
            count = 0
            while time.monotonic() < deadline:
                start = time.monotonic()
                await protocol.get(f'{args.host}:{args.port}')
                finish = time.monotonic()
                if start >= warm_end and finish <= deadline:
                    count += 1
                    samples.append((finish-start)*1000)
            return count

        counts = await asyncio.gather(*(worker() for _ in range(args.concurrency)))
        samples.sort()
        assert samples, 'No completed requests in measurement interval'
        count = sum(counts)
        result = dict(protocol='HTTP/3', quic_alpn=protocol.negotiated, connections=1,
            concurrent_streams=args.concurrency, requests=count, seconds=args.seconds,
            qps=count/args.seconds, p50_ms=samples[int((len(samples)-1)*.50)],
            p99_ms=samples[int((len(samples)-1)*.99)], errors=0, body_bytes=len(BODY),
            body_sha256=hashlib.sha256(BODY).hexdigest(), full_payload_verified=True,
            certificate_verified=True, warmup_seconds=args.warmup)
        print(json.dumps(result), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('role', choices=['server', 'client'])
    parser.add_argument('--host', required=True)
    parser.add_argument('--port', type=int, default=4433)
    parser.add_argument('--certificate', required=True)
    parser.add_argument('--private-key')
    parser.add_argument('--ready-file')
    parser.add_argument('--seconds', type=float, default=5)
    parser.add_argument('--warmup', type=float, default=1)
    parser.add_argument('--concurrency', type=int, default=1)
    args = parser.parse_args()
    asyncio.run(server(args) if args.role == 'server' else client(args))


if __name__ == '__main__':
    main()
