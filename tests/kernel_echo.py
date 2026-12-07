"""A kernel TCP/UDP echo peer for testing userspace active connect()."""
import socket
import threading

def tcp_peer(conn):
    with conn:
        while True:
            data = conn.recv(65536)
            if not data:
                return
            conn.sendall(data)

def tcp_server():
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("192.168.0.2", 9000))
        listener.listen()
        while True:
            conn, _ = listener.accept()
            threading.Thread(target=tcp_peer, args=(conn,), daemon=True).start()

threading.Thread(target=tcp_server, daemon=True).start()
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    udp.bind(("192.168.0.2", 9001))
    print("kernel TCP :9000 / UDP :9001 ready", flush=True)
    while True:
        data, peer = udp.recvfrom(65535)
        udp.sendto(data, peer)
