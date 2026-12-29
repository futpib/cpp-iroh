"""Exchange signed packets with iroh-dns through a local HTTPS test service."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess as sp
import tempfile
import threading

from proxy import tunnel
from relays import process, read


class Directory(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_PUT(self):
        if self.path != self.server.expected:
            self.send_error(404)
            return
        self.server.update = self.rfile.read(int(self.headers["content-length"]))
        if getattr(self.server, "automatic", False):
            self.server.attempts += 1
            if self.server.attempts == 1:
                self.send_error(503)
                return
            self.server.payload = self.server.update
            self.server.updates.append(self.server.payload)
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        if self.path != self.server.expected:
            self.send_error(404)
            return
        body = self.server.payload
        if getattr(self.server, "automatic", False):
            self.server.lookups += 1
        self.send_response(200)
        if self.server.chunked:
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part in [body[:30], body[30:]]:
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
            self.wfile.write(b"0\r\n\r\n")
        else:
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


def dns(zid):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as resolver:
        resolver.bind(("127.0.0.1", 0))
        resolver.settimeout(4)
        for mode in ["good", "info", "truncated"]:
            with sp.Popen(["build/discovery", "dns", str(resolver.getsockname()[1]), mode],
                          stdout=sp.PIPE) as proc:
                port = int(proc.stdout.readline())
                msg, peer = resolver.recvfrom(2048)
                question = b"\x05_iroh\x34" + zid.encode() + b"\x04test\x07invalid\0\0\x10\0\x01"
                assert msg[12:].startswith(question)
                value = f"127.0.0.1:{port}".encode()
                record = b"\x05addr=" + bytes([len(value)]) + value
                metadata = "user-data=hello 👋".encode()
                records = [record, bytes([len(metadata)]) + metadata]
                flags = 0x8380 if mode == "truncated" else 0x8180
                answer = struct.pack("!HHHHH", flags, 1, len(records), 0, 0) + question
                for item in records:
                    answer += struct.pack("!HHHIH", 0xc00c, 16, 1, 30, len(item)) + item
                resolver.sendto(bytes([msg[0] ^ 1, msg[1]]) + answer, peer)
                resolver.sendto(msg[:2] + answer, peer)
                assert proc.wait(timeout=6) == 0
    print("DNS TXT lookup and ID-only connection OK")


def main():
    rust = os.environ.get("IROH_REFERENCE", "tests/reference/target/debug/iroh-reference")
    cpp_defaults = sp.check_output(["build/discovery", "defaults"], text=True).splitlines()
    rust_defaults = sp.check_output([rust, "defaults"], text=True).splitlines()
    assert sorted(cpp_defaults) == sorted(rust_defaults), (cpp_defaults, rust_defaults)
    with tempfile.TemporaryDirectory() as tmp:
        packet = Path(tmp, "payload")
        key, cert = Path(tmp, "key.pem"), Path(tmp, "cert.pem")
        sp.run(["openssl", "req", "-new", "-x509", "-newkey", "ec", "-pkeyopt",
                "ec_paramgen_curve:prime256v1", "-noenc", "-keyout", key, "-out", cert,
                "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                "-days", "1"], check=True, capture_output=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        with HTTPServer(("127.0.0.1", 0), Directory) as http:
            http.socket = tls.wrap_socket(http.socket, server_side=True)
            zid, ticket = sp.check_output([rust, "publish", packet], text=True).split()
            dns(zid)
            http.expected = "/pkarr/" + zid
            http.payload = packet.read_bytes()
            thread = threading.Thread(target=http.serve_forever, daemon=True)
            thread.start()
            try:
                cmd = ["build/discovery", f"https://localhost:{http.server_port}/pkarr", cert, ticket]
                for http.chunked in [False, True]:
                    http.update = None
                    sp.run(cmd, timeout=10, check=True)
                    packet.write_bytes(http.update)
                    sp.run([rust, "resolve", packet], timeout=10, check=True)
                with tunnel(http.server_port) as (port, requests):
                    sp.run(cmd, env=dict(os.environ, IROH_TEST_PROXY=port), timeout=10, check=True)
                    assert len(requests) == 2
                    packet.write_bytes(http.update)
                    sp.run([rust, "resolve", packet], timeout=10, check=True)
                with tunnel(http.server_port, allow=False) as (port, requests):
                    result = sp.run(cmd, env=dict(os.environ, IROH_TEST_PROXY=port), timeout=10,
                                    text=True, capture_output=True)
                    assert result.returncode == 1 and "proxy refused" in result.stderr and len(requests) == 1
                with tunnel(http.server_port, hostname="127.0.0.1") as (port, requests):
                    wrong = [cmd[0], cmd[1].replace("localhost", "127.0.0.1"), *cmd[2:]]
                    result = sp.run(wrong, env=dict(os.environ, IROH_TEST_PROXY=port), timeout=10,
                                    text=True, capture_output=True)
                    assert result.returncode == 1 and "certificate" in result.stderr.lower(), result
                print("Proxied signed updates, proxy refusal and destination TLS check OK")
                http.payload = bytes([http.payload[0] ^ 1]) + http.payload[1:]
                result = sp.run(cmd, timeout=10, capture_output=True, text=True)
                assert result.returncode == 1 and "invalid Pkarr signature" in result.stderr, result
                print("Rust and C++ verified each other's signed addresses, rejected altered data")
                http.automatic = True
                http.attempts, http.updates, http.lookups = 0, [], 0
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:
                    silent.bind(("127.0.0.1", 0))
                    auto = [*cmd[:-1], "auto", str(silent.getsockname()[1])]
                    ticket = sp.check_output(auto, text=True, timeout=12).strip()
                    silent.settimeout(1)
                    assert silent.recv(2048)
                # Four metadata/address checks, one bare ID and two stale tickets.
                assert http.lookups == 7, http.lookups
                assert len(http.updates) >= 3
                assert http.updates[0][72:] == http.updates[1][72:] != http.updates[-1][72:]
                packet.write_bytes(http.updates[-1])
                sp.run([rust, "resolve", packet, ticket], timeout=10, check=True)
                print("ID-only and stale ticket dials, retry, metadata change and Rust verification OK")
                relay_ca = packet.with_suffix(".der")
                with process([rust, "relay", relay_ca]) as relay:
                    url = read(relay)
                    port = Path(f"{relay_ca}.port").read_text()
                    http.updates.clear()
                    request = [*cmd[:-1], "preset", url, relay_ca, port]
                    ticket = sp.check_output(request, timeout=18, text=True).strip()
                    packet.write_bytes(http.updates[-1])
                    sp.run([rust, "resolve", packet, ticket], timeout=10, check=True)
                print("n0 defaults match Rust, private relay publication and direct upgrade OK")
            finally:
                http.shutdown()
                thread.join()


if __name__ == "__main__":
    main()
