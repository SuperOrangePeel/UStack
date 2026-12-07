"""独立 RESP 对端验证压测器：逐条请求、分片回复、内容校验与断连报错。"""
import csv
import io
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time

binary = str(Path(sys.argv[1]).resolve())

def run_case(wait, size, kind='valid'):
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(1)
    listener.settimeout(5)
    port = listener.getsockname()[1]
    count = 100 if kind == 'valid' else 1
    request = b'*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n'
    value = (b'0123456789abcdef' * ((size + 15) // 16))[:size]
    reply = f'${size}\r\n'.encode() + value + b'\r\n'
    errors, seen = [], []

    def serve():
        try:
            with listener.accept()[0] as conn:
                conn.settimeout(5)
                for _ in range(count):
                    data = bytearray()
                    while len(data) < len(request):
                        chunk = conn.recv(len(request) - len(data))
                        assert chunk, 'client closed before full request'
                        data.extend(chunk)
                    assert data == request, data
                    seen.append(bytes(data))
                    conn.setblocking(False)
                    try:
                        extra = conn.recv(1, socket.MSG_PEEK)
                        assert not extra, 'unexpected pipelined request before reply'
                    except BlockingIOError:
                        pass
                    finally:
                        conn.settimeout(5)
                    if kind == 'close':
                        return
                    outgoing = reply if kind == 'valid' else reply[:-3] + b'X\r\n'
                    conn.sendall(outgoing[:1])
                    time.sleep(.0001)  # 强制出现需要继续接收的部分回复。
                    conn.sendall(outgoing[1:])
        except BaseException as error:
            errors.append(error)
        finally:
            listener.close()

    thread = threading.Thread(target=serve)
    thread.start()
    proc = subprocess.run([binary, '127.0.0.1', str(port), 'key', str(size), str(count), wait],
                          capture_output=True, text=True, timeout=15)
    thread.join(timeout=6)
    assert not thread.is_alive() and not errors, errors
    assert len(seen) == count, seen
    if kind == 'valid':
        assert proc.returncode == 0, proc.stderr
        row, = csv.DictReader(io.StringIO(proc.stdout))
        assert float(row['rps']) > 0 and float(row['p99_latency_ms']) >= float(row['p50_latency_ms'])
    else:
        assert proc.returncode != 0, 'bad reply was counted as success'
        assert ('mismatch' if kind == 'wrong' else 'recv') in proc.stderr, proc.stderr
    print(wait, size, kind, 'PASS')

for wait in ('poll', 'busy'):
    for size in (1, 64, 1024):
        run_case(wait, size)
    for kind in ('wrong', 'close'):
        run_case(wait, 64, kind)
print('native GET benchmark: P1 request order, complete payload validation, fragmented replies and failures PASS')
