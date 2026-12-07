"""Kernel sockets test the userspace peer: binary UDP, concurrent TCP, FIN, backpressure."""
import argparse
import concurrent.futures
import socket
import threading
import time

parser = argparse.ArgumentParser()
parser.add_argument("--ip", default="192.168.0.119")
parser.add_argument("--workers", type=int, default=16)
parser.add_argument("--bytes", type=int, default=4 * 1024 * 1024)
parser.add_argument("--tcp-only", action="store_true", help="UDP has no retransmission; skip it in loss tests")
args = parser.parse_args()

if not args.tcp_only:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(5)
        for payload in (b"", b"a", bytes(range(128)), bytes(range(256)) * 5 + bytes(range(192))):
            udp.sendto(payload, (args.ip, 8889))
            got, peer = udp.recvfrom(2000)
            assert got == payload and peer == (args.ip, 8889), (len(payload), len(got), peer)
    print("UDP empty/text/binary/1472-byte datagrams: PASS", flush=True)

def echo(size, delay=0):
    payload = (bytes(range(256)) * ((size + 255) // 256))[:size]
    with socket.socket() as tcp:
        tcp.settimeout(60)
        if delay:
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        tcp.connect((args.ip, 9999))
        errors = []
        def send():
            try:
                tcp.sendall(payload)
                tcp.shutdown(socket.SHUT_WR)
            except Exception as exc:
                errors.append(exc)
        sender = threading.Thread(target=send)
        sender.start()
        if delay:
            time.sleep(delay)  # Deliberately fill the peer receive window.
        got = bytearray()
        while True:
            block = tcp.recv(65536)
            if not block:
                break
            got.extend(block)
        sender.join(60)
        assert not sender.is_alive() and not errors, errors
        assert got == payload, (size, len(got))
    return size

start = time.monotonic()
with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
    sizes = list(pool.map(echo, [65536 + i * 17 for i in range(args.workers * 4)]))
print(f"TCP concurrent binary echo + half-close: PASS ({len(sizes)} connections)", flush=True)
echo(args.bytes, delay=1)
print(f"TCP {args.bytes}-byte transfer + small receive window: PASS ({time.monotonic()-start:.2f}s)", flush=True)
