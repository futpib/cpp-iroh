"""Hold one live FTLC stream across outages of two independent Rust relays."""

from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import select
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit

from interop import BIN_DIR, RUST
from proxy import tunnel


@contextmanager
def process(cmd, **env):
    with sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE, text=True,
                  env=dict(os.environ, IROH_TEST_RESTART="1", **env)) as proc:
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.kill()


def read(proc):
    if not select.select([proc.stdout], [], [], 15)[0]:
        raise TimeoutError(proc.args[0])
    line = proc.stdout.readline().strip()
    assert line, proc.args
    return line


def advance(proc):
    proc.stdin.write("continue\n")
    proc.stdin.flush()


@contextmanager
def bridge(listener, port):
    # Forward opaque TLS records. Pausing one bridge simulates a broken
    # connection with no TCP close, while the other peer stays registered.
    with listener.accept()[0] as local, socket.create_connection(("127.0.0.1", port), timeout=5) as remote:
        paused = threading.Event()
        stopped = threading.Event()
        local.settimeout(5)

        def forward():
            try:
                while not stopped.is_set():
                    for src in select.select([local, remote], [], [], 0.1)[0]:
                        data = src.recv(16384)
                        if not data:
                            return
                        if not paused.is_set():
                            (remote if src is local else local).sendall(data)
            finally:
                for stream in [local, remote]:
                    try:
                        stream.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass

        thread = threading.Thread(target=forward)
        thread.start()
        try:
            yield paused
        finally:
            stopped.set()
            thread.join()


def partial():
    with ExitStack() as stack:
        folder = stack.enter_context(tempfile.TemporaryDirectory())
        ca1, ca2 = folder + "/a.der", folder + "/b.der"
        proxy = stack.enter_context(socket.socket())
        proxy.bind(("127.0.0.1", 0))
        proxy.listen()
        proxy.settimeout(10)
        url = f"https://localhost:{proxy.getsockname()[1]}/"
        first = stack.enter_context(process([RUST, "relay", ca1], IROH_TEST_RELAY_PUBLIC=url))
        second = stack.enter_context(process([RUST, "relay", ca2]))
        port = urlsplit(read(first)).port
        app = stack.enter_context(process([BIN_DIR / "relays", url, ca1, read(second), ca2]))
        a = stack.enter_context(bridge(proxy, port))
        stack.enter_context(bridge(proxy, port))
        proxy.close()
        assert read(app) == "connected"
        if os.getenv("IROH_TEST_RELAY_IDLE"):
            time.sleep(33)
        a.set()
        advance(app)
        assert read(app) == "survived partial outage"
        assert app.wait(timeout=10) == 0
        print("Silent one-peer outage, ping timeout and EndpointGone failover OK", flush=True)


def ipv6():
    with ExitStack() as stack:
        folder = stack.enter_context(tempfile.TemporaryDirectory())
        args, ports = [], []
        for i in range(2):
            ca = f"{folder}/{i}.der"
            relay = stack.enter_context(process([RUST, "relay", ca], IROH_TEST_RELAY_BIND="::1"))
            args.extend([read(relay), ca])
            ports.append(Path(ca + ".port").read_text())
        sp.run([BIN_DIR / "relays", *args, "ipv6", *ports], timeout=15, check=True)
        print("IPv6 WebSocket and QAD network report OK", flush=True)


def startup(url, ca):
    # Hold relay registration until a stale direct route is already in use.
    ready = threading.Event()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:
        silent.bind(("127.0.0.1", 0))
        silent.settimeout(5)
        with tunnel(urlsplit(url).port, ready=ready) as (port, requests):
            cmd = [BIN_DIR / "relays", "startup", url, ca, port, str(silent.getsockname()[1])]
            with process(cmd) as dialer:
                assert silent.recv(2048)
                ready.set()
                assert dialer.wait(timeout=6) == 0
                assert len(requests) == 1
    print("Immediate dial recovered over a relay that came online during a UDP attempt", flush=True)


def main():
    with ExitStack() as stack:
        folder = stack.enter_context(tempfile.TemporaryDirectory())
        ca1, ca2 = folder + "/a.der", folder + "/b.der"
        a = stack.enter_context(process([RUST, "relay", ca1]))
        b = stack.enter_context(process([RUST, "relay", ca2]))
        first, second = read(a), read(b)
        startup(first, ca1)
        with tunnel(urlsplit(first).port) as (port, requests):
            sp.run([BIN_DIR / "relays", "proxy", first, ca1, port], check=True, timeout=15)
            assert len(requests) == 1
        print("Relay traffic over a local HTTP CONNECT proxy OK", flush=True)
        unused = stack.enter_context(socket.socket())
        unused.bind(("127.0.0.1", 0))
        bad = f"https://127.0.0.1:{unused.getsockname()[1]}/"
        ports = [Path(cert + ".port").read_text() for cert in (ca1, ca2)]
        app = stack.enter_context(process([BIN_DIR / "relays", first, ca1, second, ca2, bad, *ports]))
        assert read(app) == "registered"
        advance(a)
        assert read(a) == "down"
        advance(app)
        assert read(app) == "failed-over"
        advance(a)
        assert read(a) == first
        advance(app)
        assert read(app) == "reconnected"
        b.kill()
        b.wait()
        advance(app)
        assert read(app) == "same stream survived both outages"
        assert app.wait(timeout=10) == 0
        print("Live relay changes, failover, reconnect and stream continuity OK", flush=True)


def churn():
    with tempfile.TemporaryDirectory() as folder:
        ca = folder + "/r.der"
        with process([RUST, "relay", ca]) as relay:
            sp.run([BIN_DIR / "relay_churn", read(relay), ca, "4224"], check=True, timeout=900)


if __name__ == "__main__":
    if sys.argv[1:] == ["--churn"]:
        churn()
    else:
        main()
        ipv6()
        partial()
