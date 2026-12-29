"""Local fixture for an HTTP tunnel to one preconfigured loopback port."""

from contextlib import contextmanager
import select
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
from threading import Thread


@contextmanager
def tunnel(target_port, allow=True, hostname="localhost", ready=None):
    authority = f"{hostname}:{target_port}"
    expected = f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode()
    requests = []

    class Handler(BaseRequestHandler):
        def handle(self):
            client = self.request
            client.settimeout(5)
            data = b""
            while len(data) < len(expected):
                chunk = client.recv(2048)
                if not chunk:
                    return
                data += chunk
            requests.append(data)
            if data != expected or not allow:
                client.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                return
            if ready is not None and not ready.wait(5):
                return
            try:
                with socket.create_connection(("127.0.0.1", target_port), timeout=5) as server:
                    client.sendall(b"HTTP/1.1 200 Connection established\r\n")
                    client.sendall(b"X-Local: test\r\n\r\n")
                    while True:
                        readable, _, _ = select.select([client, server], [], [], 5)
                        if not readable:
                            return
                        for src in readable:
                            buf = src.recv(65536)
                            if not buf:
                                return
                            (server if src is client else client).sendall(buf)
            except ConnectionError:
                return

    with ThreadingTCPServer(("127.0.0.1", 0), Handler) as listener:
        task = Thread(target=listener.serve_forever, args=(0.05,))
        task.start()
        try:
            yield str(listener.server_address[1]), requests
        finally:
            listener.shutdown()
            task.join()
    assert requests and all(data == expected for data in requests)
