#!/usr/bin/env python3
"""Test the installed-style FTLC consumer over real loopback UDP sockets."""

import base64
import os
import socket
import subprocess as sp
import time
from pathlib import Path
import tempfile
import threading
from unittest.mock import patch

if not __debug__:
    raise RuntimeError("The interoperability tests require Python assertions")

BIN_DIR = Path(os.environ.get("IROH_TEST_BIN_DIR", "build"))
CPP = str(BIN_DIR / "peer")
RUST = os.environ.get("IROH_REFERENCE", "tests/reference/target/debug/iroh-reference")
ALPN = "iroh-example/echo/0"


def peer(binary, mode, ip, *args, alpn=ALPN):
    addr = ip if binary == CPP else ("[::1]:0" if ip == "::1" else "127.0.0.1:0")
    return [binary, mode, alpn, addr, *args]


def stale_address(ticket, port):
    raw = base64.b32decode(ticket[8:].upper() + "=" * (-len(ticket[8:]) % 8))
    assert raw[33] == 1
    address = bytes.fromhex("01007f000001")
    while port >= 128:
        address += bytes([128 | (port & 127)])
        port >>= 7
    raw = raw[:33] + bytes([2]) + address + bytes([port]) + raw[34:]
    return "endpoint" + base64.b32encode(raw).decode().lower().rstrip("=")


def exchange(server, client, ip, stale=None, adapters=None):
    def options(index):
        if adapters is None:
            return {}
        fd = adapters[index].fileno()
        return dict(pass_fds=(fd,), env=dict(os.environ, IROH_TEST_CUSTOM_FD=str(fd)))

    start = time.monotonic()
    cmd = peer(server, "serve", ip)
    with sp.Popen(cmd, stdout=sp.PIPE, text=True, **options(0)) as listener:
        try:
            identity, _, ticket = listener.stdout.readline().split()
            if stale:
                ticket = stale_address(ticket, stale.getsockname()[1])
            result = sp.run(peer(client, "dial", ip, ticket), check=True,
                            stdout=sp.PIPE, text=True, timeout=20, **options(1))
            out, _ = listener.communicate(timeout=10)
            assert listener.returncode == 0
            local, remote = result.stdout.splitlines()
            assert remote == "peer " + identity and out.strip() == "peer " + local.split()[0]
            path = "custom Unix datagram" if adapters else ip
            print(f"{client} -> {server} ({path}) OK {time.monotonic() - start:.2f}s", flush=True)
        finally:
            if listener.poll() is None:
                listener.kill()


def datagrams():
    for options in [{}, {"IROH_TEST_NO_DATAGRAM": "1"}]:
        with patch.dict(os.environ, IROH_TEST_DATAGRAMS="1", **options):
            exchange(RUST, CPP, "127.0.0.1")
            exchange(CPP, RUST, "127.0.0.1")
    print("Batch datagrams and negotiated stream-only connections OK", flush=True)


def binding():
    for policy in [{}, {"IROH_TEST_CLASSICAL": "1"}]:
        with patch.dict(os.environ, IROH_TEST_BINDING="1", **policy):
            exchange(RUST, CPP, "127.0.0.1")
            exchange(CPP, RUST, "127.0.0.1")
    print("TLS exporter channel binding for both key exchange policies OK", flush=True)


def ciphers():
    suites = sp.check_output([CPP, "ciphers"], text=True).split()
    assert "chacha" in suites
    for cipher in suites:
        print(f"Testing {cipher} only", flush=True)
        with patch.dict(os.environ, IROH_TEST_CIPHER=cipher):
            exchange(RUST, CPP, "127.0.0.1")
            exchange(CPP, RUST, "127.0.0.1")


def custom(server, client):
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with a, b:
        exchange(server, client, "127.0.0.1", adapters=(a, b))


def migration(server):
    ip = "127.0.0.1"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, sp.Popen(
            peer(server, "serve", ip), stdout=sp.PIPE, text=True) as listener:
        udp.bind((ip, 0))
        udp.settimeout(0.1)
        identity, port, ticket = listener.stdout.readline().split()
        destination = (ip, int(port))
        stopped = threading.Event()
        traffic = [0, 0]

        def forward():
            client = None
            while not stopped.is_set():
                try:
                    buf, src = udp.recvfrom(65536)
                except socket.timeout:
                    continue
                if src == destination:
                    traffic[0] += len(buf)
                    udp.sendto(buf, client)
                else:
                    traffic[1] += len(buf)
                    client = src
                    udp.sendto(buf, destination)

        proxy = threading.Thread(target=forward)
        proxy.start()
        try:
            env = dict(os.environ, IROH_TEST_PATH=str(udp.getsockname()[1]))
            result = sp.run(peer(CPP, "dial", ip, ticket), check=True, env=env,
                            stdout=sp.PIPE, text=True, timeout=20)
            out, _ = listener.communicate(timeout=10)
            assert listener.returncode == 0
            local, remote = result.stdout.splitlines()
            assert remote == "peer " + identity and out.strip() == "peer " + local.split()[0]
            assert min(traffic) >= 1048576, traffic
            print(f"Live stream migrated to second UDP path with {server} OK", flush=True)
        finally:
            stopped.set()
            proxy.join()
            if listener.poll() is None:
                listener.kill()


def concurrent():
    ip = "127.0.0.1"
    with sp.Popen(peer(CPP, "multi", ip), stdout=sp.PIPE, text=True) as listener:
        clients = []
        try:
            identity, _, ticket = listener.stdout.readline().split()
            for _ in range(4):
                clients.append(sp.Popen(peer(RUST, "dial", ip, ticket), stdout=sp.PIPE, text=True))
            ids = set()
            for proc in clients:
                out, _ = proc.communicate(timeout=20)
                assert proc.returncode == 0
                local, remote = out.splitlines()
                assert remote == "peer " + identity
                ids.add(local.split()[0])
            out, _ = listener.communicate(timeout=10)
            assert listener.returncode == 0 and len(ids) == 4
            assert set(out.splitlines()) == {"peer " + i for i in ids}
            print("Four simultaneous Rust clients on one C++ endpoint OK", flush=True)
        finally:
            for proc in [listener, *clients]:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()


def reject(case):
    ip = "127.0.0.1"
    wrong = "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"
    server, client = (CPP, RUST) if case == "client ID" else (RUST, CPP)
    cmd = peer(server, "serve", ip, *([wrong] if server == CPP else []))
    with sp.Popen(cmd, stdout=sp.PIPE, stderr=sp.PIPE, text=True) as listener:
        try:
            _, _, ticket = listener.stdout.readline().split()
            if case == "server ID":
                raw = base64.b32decode(ticket[8:].upper() + "=" * (-len(ticket[8:]) % 8))
                raw = raw[:1] + bytes.fromhex(wrong) + raw[33:]
                ticket = "endpoint" + base64.b32encode(raw).decode().lower().rstrip("=")
            protocol = "mismatch" if case == "ALPN" else ALPN
            result = sp.run(peer(client, "dial", ip, ticket, alpn=protocol),
                            capture_output=True, text=True, timeout=10)
            out, err = listener.communicate(timeout=10)
            cpp, rust = (listener, result) if server == CPP else (result, listener)
            assert cpp.returncode == 1 and rust.returncode > 0, (result, out, err)
            if case == "ALPN":
                assert "120" in err or "protocol" in err.lower(), err
            else:
                assert "peer endpoint ID mismatch" in (err if server == CPP else result.stderr)
            assert "peer " not in (out if server == CPP else result.stdout)
            print(f"Rejected mismatched {case}", flush=True)
        finally:
            if listener.poll() is None:
                listener.kill()


def relayed():
    with tempfile.TemporaryDirectory() as tmp:
        cert = tmp + "/relay.der"
        with sp.Popen([RUST, "relay", cert], stdout=sp.PIPE, text=True) as relay:
            try:
                url = relay.stdout.readline().strip()
                assert url.startswith("https://localhost:")
                with patch.dict(os.environ, IROH_TEST_RELAY=url, IROH_TEST_CA=cert):
                    # Use the system CA bundle, which does not contain the temporary root.
                    env = dict(os.environ, IROH_TEST_CA="/etc/ssl/certs/ca-certificates.crt")
                    result = sp.run(peer(CPP, "serve", "127.0.0.1"), env=env,
                                    capture_output=True, text=True, timeout=10)
                    assert result.returncode == 1 and "certificate" in result.stderr.lower(), result
                    print("Rejected untrusted relay certificate", flush=True)
                    print("Testing relay-only tickets via Rust iroh-relay v3", flush=True)
                    exchange(CPP, RUST, "127.0.0.1")
                    exchange(RUST, CPP, "127.0.0.1")
                    with patch.dict(os.environ, IROH_TEST_UPGRADE="1"):
                        print("Testing upgrades from relay-only tickets to direct paths", flush=True)
                        for server, client in [(RUST, CPP), (CPP, RUST)]:
                            exchange(server, client, "127.0.0.1")
                        with patch.dict(os.environ, IROH_TEST_AFFINITY="1"):
                            exchange(RUST, CPP, "127.0.0.1")
                        with patch.dict(os.environ, IROH_TEST_DIRECT_FIRST="1"):
                            print("Testing UDP first with trusted relay backup", flush=True)
                            exchange(RUST, CPP, "127.0.0.1")
                            exchange(CPP, RUST, "127.0.0.1")
                        with patch.dict(os.environ, IROH_TEST_QAD_PORT=Path(cert + ".port").read_text()):
                            exchange(CPP, CPP, "127.0.0.1")
                        with sp.Popen([RUST, "relay", cert + ".other"], stdout=sp.PIPE, text=True) as other:
                            try:
                                assert other.stdout.readline().startswith("https://localhost:")
                                env = dict(os.environ, IROH_TEST_QAD_PORT=Path(cert + ".other.port").read_text())
                                result = sp.run(peer(CPP, "serve", "127.0.0.1"), env=env,
                                                capture_output=True, text=True, timeout=10)
                                assert result.returncode == 1 and "no observed address" in result.stderr, result
                                print("Ignored address report from untrusted QUIC service", flush=True)
                            finally:
                                other.kill()
                        exchange(CPP, CPP, "::1")
                        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:
                            silent.bind(("127.0.0.1", 0))
                            silent.settimeout(1)
                            exchange(RUST, CPP, "127.0.0.1", silent)
                            assert len(silent.recv(1500)) >= 1200
                            print("Stale UDP -> relay -> direct OK", flush=True)
            finally:
                relay.kill()


if __name__ == "__main__":
    os.environ.pop("IROH_TEST_RELAY", None)
    os.environ.pop("IROH_TEST_CLASSICAL", None)
    with patch.dict(os.environ, IROH_TEST_CLASSICAL="1"):
        exchange(RUST, CPP, "127.0.0.1")
        exchange(CPP, RUST, "127.0.0.1")
        print("Classical X25519 fallback OK", flush=True)
    print("Testing X25519MLKEM768", flush=True)
    binding()
    ciphers()
    datagrams()
    with patch.dict(os.environ, IROH_TEST_CREDIT="1"):
        exchange(RUST, CPP, "127.0.0.1")
        exchange(CPP, RUST, "127.0.0.1")
        print("Rust opened streams after C++ raised the limit from zero", flush=True)
    with patch.dict(os.environ, IROH_TEST_ALPN_FALLBACK="1", IROH_TEST_BINARY="1"):
        print("Negotiating a binary ALPN as the second choice", flush=True)
        exchange(RUST, CPP, "127.0.0.1")
        exchange(CPP, RUST, "127.0.0.1")
    custom(CPP, RUST)
    custom(RUST, CPP)
    for ip in ["127.0.0.1", "::1"]:
        exchange(RUST, CPP, ip)
        exchange(CPP, RUST, ip)
        exchange(CPP, CPP, ip)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:
        silent.bind(("127.0.0.1", 0))
        silent.settimeout(1)
        exchange(RUST, CPP, "127.0.0.1", silent)
        assert len(silent.recv(1500)) >= 1200
        print("Reached Rust peer after silent first address", flush=True)
    with patch.dict(os.environ, IROH_TEST_CONTROL="1"):
        print("Testing STOP_SENDING, RESET_STREAM and binary application close", flush=True)
        exchange(RUST, CPP, "127.0.0.1")
        exchange(CPP, RUST, "127.0.0.1")
    with patch.dict(os.environ, IROH_TEST_SESSIONS="1"):
        print("Testing TLS resumption and 0-RTT in both directions", flush=True)
        exchange(RUST, CPP, "127.0.0.1")
        exchange(CPP, RUST, "127.0.0.1")
        with patch.dict(os.environ, IROH_TEST_BINARY="1"):
            print("Testing opaque binary ALPN and resumption", flush=True)
            exchange(RUST, CPP, "127.0.0.1")
            exchange(CPP, RUST, "127.0.0.1")
        with patch.dict(os.environ, IROH_TEST_CLEAR="1"):
            exchange(CPP, RUST, "127.0.0.1")
    concurrent()
    with patch.dict(os.environ, IROH_TEST_ROUTER="1"):
        concurrent()
    with patch.dict(os.environ, IROH_TEST_RETRY="1"):
        print("Requiring QUIC Retry on the C++ listener", flush=True)
        exchange(CPP, RUST, "127.0.0.1")
    migration(CPP)
    migration(RUST)
    for flag in ["IROH_TEST_DUAL", "IROH_TEST_REBIND"]:
        with patch.dict(os.environ, {flag: "1"}):
            exchange(CPP, CPP, "127.0.0.1")
            exchange(RUST, CPP, "127.0.0.1")
    for case in ["client ID", "server ID", "ALPN"]:
        reject(case)
    relayed()
