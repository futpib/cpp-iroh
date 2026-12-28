#!/usr/bin/env python3
"""Test the installed-style FTLC consumer over real loopback UDP sockets."""

import base64
import os
import subprocess as sp
import time

CPP = "build/peer"
RUST = os.environ.get("IROH_REFERENCE", "tests/reference/target/debug/iroh-reference")
ALPN = "iroh-example/echo/0"


def peer(binary, mode, ip, *args, alpn=ALPN):
    addr = ip if binary == CPP else ("[::1]:0" if ip == "::1" else "127.0.0.1:0")
    return [binary, mode, alpn, addr, *args]


def exchange(server, client, ip):
    start = time.monotonic()
    cmd = peer(server, "serve", ip, *(["full"] if server == RUST else []))
    with sp.Popen(cmd, stdout=sp.PIPE, text=True) as listener:
        try:
            identity, _, ticket = listener.stdout.readline().split()
            result = sp.run(peer(client, "dial", ip, ticket), check=True,
                            stdout=sp.PIPE, text=True, timeout=20)
            out, _ = listener.communicate(timeout=10)
            assert listener.returncode == 0
            local, remote = result.stdout.splitlines()
            assert remote == "peer " + identity and out.strip() == "peer " + local.split()[0]
            print(f"{client} -> {server} ({ip}) OK {time.monotonic() - start:.2f}s", flush=True)
        finally:
            if listener.poll() is None:
                listener.kill()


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
            assert result.returncode > 0 and listener.returncode > 0, (result, out, err)
            if case == "ALPN":
                assert "120" in err or "protocol" in err.lower(), err
            else:
                assert "peer endpoint ID mismatch" in (err if server == CPP else result.stderr)
            assert "peer " not in (out if server == CPP else result.stdout)
            print(f"Rejected mismatched {case}", flush=True)
        finally:
            if listener.poll() is None:
                listener.kill()


if __name__ == "__main__":
    for ip in ["127.0.0.1", "::1"]:
        exchange(RUST, CPP, ip)
        exchange(CPP, RUST, ip)
        exchange(CPP, CPP, ip)
    for case in ["client ID", "server ID", "ALPN"]:
        reject(case)
