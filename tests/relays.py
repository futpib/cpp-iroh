"""Hold one live FTLC stream across outages of two independent Rust relays."""

from contextlib import ExitStack, contextmanager
import os
import select
import socket
import subprocess as sp
import tempfile

from interop import RUST


@contextmanager
def process(cmd):
    with sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE, text=True,
                  env=dict(os.environ, IROH_TEST_RESTART="1")) as proc:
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


def main():
    with ExitStack() as stack:
        folder = stack.enter_context(tempfile.TemporaryDirectory())
        ca1, ca2 = folder + "/a.der", folder + "/b.der"
        a = stack.enter_context(process([RUST, "relay", ca1]))
        b = stack.enter_context(process([RUST, "relay", ca2]))
        first, second = read(a), read(b)
        unused = stack.enter_context(socket.socket())
        unused.bind(("127.0.0.1", 0))
        bad = f"https://127.0.0.1:{unused.getsockname()[1]}/"
        app = stack.enter_context(process(["build/relays", first, ca1, second, ca2, bad]))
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
        print("Trusted relay selection, failover, reconnect and stream continuity OK", flush=True)


if __name__ == "__main__":
    main()
