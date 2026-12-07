"""Exercise the real Redis server through kernel TCP clients, without redis-py."""
import concurrent.futures
import socket

class Redis:
    def __init__(self):
        self.socket = socket.create_connection(("192.168.0.119", 6379), timeout=15)
        self.file = self.socket.makefile("rb")
    def encode(self, *parts):
        parts = [p if isinstance(p, bytes) else str(p).encode() for p in parts]
        return b"*%d\r\n" % len(parts) + b"".join(b"$%d\r\n" % len(p) + p + b"\r\n" for p in parts)
    def read(self):
        line = self.file.readline()
        assert line.endswith(b"\r\n"), line
        kind, body = line[:1], line[1:-2]
        if kind == b"+": return body
        if kind == b"-": raise AssertionError(body)
        if kind == b":": return int(body)
        if kind == b"*": return [self.read() for _ in range(int(body))]
        if kind == b"$":
            count = int(body)
            if count < 0: return None
            data = self.file.read(count)
            assert len(data) == count and self.file.read(2) == b"\r\n"
            return data
        raise AssertionError(line)
    def command(self, *parts):
        self.socket.sendall(self.encode(*parts))
        return self.read()
    def close(self):
        self.file.close(); self.socket.close()

r = Redis()
assert r.command("PING") == b"PONG"
payload = bytes(range(256)) * 4096
assert r.command("SET", "ustack:binary", payload) == b"OK"
assert r.command("GET", "ustack:binary") == payload
assert r.command("MULTI") == b"OK"
assert r.command("SET", "ustack:transaction", "ok") == b"QUEUED"
assert r.command("GET", "ustack:transaction") == b"QUEUED"
assert r.command("EXEC") == [b"OK", b"ok"]
batch = b"".join(r.encode("PING") for _ in range(1000))
r.socket.sendall(batch)
assert all(r.read() == b"PONG" for _ in range(1000))
print("Redis PING, 1 MiB binary SET/GET, MULTI/EXEC, 1000-command pipeline: PASS", flush=True)

def parallel(index):
    client = Redis()
    try:
        for j in range(20):
            key, value = f"ustack:test:{index}:{j}", f"{index}/{j}"
            assert client.command("SET", key, value) == b"OK"
            assert client.command("GET", key) == value.encode()
    finally:
        client.close()
with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
    list(pool.map(parallel, range(16)))
subscriber = Redis()
assert subscriber.command("SUBSCRIBE", "ustack:channel") == [b"subscribe", b"ustack:channel", 1]
assert r.command("PUBLISH", "ustack:channel", "hello") == 1
assert subscriber.read() == [b"message", b"ustack:channel", b"hello"]
subscriber.close(); r.close()
print("Redis 16 concurrent clients, 320 SET/GET pairs, PUB/SUB: PASS", flush=True)
