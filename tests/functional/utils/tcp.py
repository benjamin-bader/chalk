"""
Loopback TCP forwarding for tests.
"""

import socket
import threading
from contextlib import contextmanager
from typing import Iterator


def _pipe(src: socket.socket, dst: socket.socket):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _relay(client: socket.socket, upstream: socket.socket):
    pipes = [
        threading.Thread(target=_pipe, args=(client, upstream), daemon=True),
        threading.Thread(target=_pipe, args=(upstream, client), daemon=True),
    ]
    for pipe in pipes:
        pipe.start()
    for pipe in pipes:
        pipe.join()
    client.close()
    upstream.close()


@contextmanager
def loopback_forward(host: str, port: int) -> Iterator[int]:
    """
    Listen on 127.0.0.1 and relay every connection to host:port.
    Yields the local port.
    """
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(64)

    def serve():
        while True:
            try:
                client, _ = server.accept()
            except OSError:
                return  # server closed
            try:
                upstream = socket.create_connection((host, port), timeout=10)
                upstream.settimeout(None)
            except OSError:
                client.close()
                continue
            threading.Thread(
                target=_relay, args=(client, upstream), daemon=True
            ).start()

    threading.Thread(target=serve, daemon=True).start()
    try:
        yield server.getsockname()[1]
    finally:
        server.close()
