"""Exchange signed packets with iroh-dns through a local HTTPS test service."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import ssl
import subprocess as sp
import tempfile
import threading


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


def main():
    rust = os.environ.get("IROH_REFERENCE", "tests/reference/target/debug/iroh-reference")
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
                http.payload = bytes([http.payload[0] ^ 1]) + http.payload[1:]
                result = sp.run(cmd, timeout=10, capture_output=True, text=True)
                assert result.returncode == 1 and "invalid Pkarr signature" in result.stderr, result
                print("Rust and C++ verified each other's signed addresses, rejected altered data")
                http.automatic = True
                http.attempts, http.updates = 0, []
                ticket = sp.check_output([*cmd[:-1], "auto"], text=True, timeout=12).strip()
                assert len(http.updates) >= 3
                assert http.updates[0][72:] == http.updates[1][72:] != http.updates[-1][72:]
                packet.write_bytes(http.updates[-1])
                sp.run([rust, "resolve", packet, ticket], timeout=10, check=True)
                print("ID-only dial, retry, republish, address change and Rust verification OK")
            finally:
                http.shutdown()
                thread.join()


if __name__ == "__main__":
    main()
