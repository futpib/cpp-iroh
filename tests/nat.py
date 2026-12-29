#!/usr/bin/env python3
"""Run real UDP hole punching behind two private, stateful Linux NATs."""

from contextlib import ExitStack, contextmanager
import itertools
import json
import os
from pathlib import Path
import select
import subprocess as sp
import sys
import tempfile
import time

from interop import CPP, RUST, ALPN

RELAY = "192.0.2.1"
NETWORK = "/proc/self/ns/net"


def run(*args, **kwargs):
    return sp.run(args, check=True, text=True, **kwargs)


def isolated(forwarding=True):
    # Refuse to touch any network unless we were launched inside a fresh
    # unshared netns. No named namespaces, host interfaces or host rules.
    if len(sys.argv) == 1:
        parent = str(os.stat(NETWORK).st_ino)
        user = str(os.stat("/proc/self/ns/user").st_ino)
        result = sp.run(["unshare", "--user", "--map-root-user", "--net", "--mount",
                         sys.executable, "-B", sys.argv[0], parent, user])
        if str(os.stat(NETWORK).st_ino) != parent:
            raise RuntimeError("parent namespace changed")
        sys.exit(result.returncode)
    if (len(sys.argv) != 3 or os.stat(NETWORK).st_ino == int(sys.argv[1])
            or os.stat("/proc/self/ns/user").st_ino == int(sys.argv[2])):
        raise RuntimeError("run the script without arguments")
    links = json.loads(run("ip", "-j", "link", capture_output=True).stdout)
    if len(links) != 1 or links[0]["ifname"] != "lo" or "UP" in links[0]["flags"]:
        raise RuntimeError("expected a fresh, empty network namespace")
    run("ip", "link", "set", "lo", "up")
    if forwarding:
        enable_forwarding([])


def enable_forwarding(prefix):
    if run(*prefix, "cat", "/proc/sys/net/ipv4/ip_forward", capture_output=True).stdout.strip() != "1":
        # Only in the new WAN or NAT router namespace.
        run(*prefix, "sysctl", "-qw", "net.ipv4.ip_forward=1")


@contextmanager
def namespace():
    # The holder lives only while the test process keeps its stdin open.
    script = "import sys; print('ready', flush=True); sys.stdin.buffer.read()"
    with sp.Popen(["unshare", "--net", sys.executable, "-c", script],
                  stdin=sp.PIPE, stdout=sp.PIPE, text=True) as proc:
        try:
            if proc.stdout.readline() != "ready\n":
                raise RuntimeError("cannot create test network")
            path = f"/proc/{proc.pid}/ns/net"
            if os.stat(path).st_ino in (os.stat(NETWORK).st_ino, int(sys.argv[1])):
                raise RuntimeError("network namespace is not isolated")
            prefix = ["nsenter", f"--net={path}", "--"]
            run(*prefix, "ip", "link", "set", "lo", "up")
            yield str(proc.pid), prefix
        finally:
            proc.stdin.close()


def configure(prefix, dev, address):
    run(*prefix, "ip", "addr", "add", address + "/30", "dev", dev)
    run(*prefix, "ip", "link", "set", dev, "up")


def network(stack, n, public, other):
    router, gateway = stack.enter_context(namespace())
    leaf, peer = stack.enter_context(namespace())
    up = f"uplink{n}"
    wan = f"wan{n}"
    private = f"10.{n}.0"
    run("ip", "link", "add", up, "type", "veth", "peer", "name", wan)
    run("ip", "link", "set", wan, "netns", router)
    run(*gateway, "ip", "link", "add", "lan", "type", "veth", "peer", "name", "eth0")
    run(*gateway, "ip", "link", "set", "eth0", "netns", leaf)
    configure([], up, public + ".1")
    configure(gateway, wan, public + ".2")
    configure(gateway, "lan", private + ".1")
    configure(peer, "eth0", private + ".2")
    run(*gateway, "ip", "route", "add", "default", "via", public + ".1")
    run(*peer, "ip", "route", "add", "default", "via", private + ".1")
    enable_forwarding(gateway)
    run(*gateway, "nft", "-f", "-", input=f"""
table ip test {{
    chain input {{
        type filter hook input priority filter; policy drop;
    }}
    chain forward {{
        type filter hook forward priority filter; policy drop;
        iifname "lan" ip saddr {private}.2 ip daddr {{ {RELAY}, {other}.2 }} counter accept
        iifname "{wan}" ct state established,related counter accept
        counter drop
    }}
    chain translate {{
        type nat hook postrouting priority srcnat; policy accept;
        oifname "{wan}" ip saddr {private}.2 counter masquerade
    }}
}}
""")
    return peer, private + ".2", gateway, public + ".2"


def command(network, binary, mode, *args):
    prefix, ip, _, _ = network
    return [*prefix, binary, mode, ALPN, ip + ":0" if binary == RUST else ip, *args]


def line(proc):
    if not select.select([proc.stdout], [], [], 20)[0]:
        raise TimeoutError("timed out waiting for peer")
    value = proc.stdout.readline().strip()
    if not value:
        raise RuntimeError(f"peer failed: {proc.args}")
    return value


@contextmanager
def start(cmd, env=None, interactive=False):
    options = {"stdin": sp.PIPE, "bufsize": 0} if interactive else {"text": True}
    with sp.Popen(cmd, env=env, stdout=sp.PIPE, **options) as proc:
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.kill()


def interfaces(net):
    prefix, ip = net[:2]
    with start([*prefix, CPP, "interfaces", ip]) as peer:
        assert line(peer) == "add"
        args = ["2001:db8::123/128", "dev", "lo"]
        run(*prefix, "ip", "addr", "add", *args, "nodad")
        try:
            assert line(peer) == "remove"
        finally:
            run(*prefix, "ip", "addr", "del", *args)
        assert peer.wait(timeout=12) == 0
    print("Wildcard addresses tracked interface changes and accepted a connection", flush=True)


def exchange(a, b, env, server, client):
    print(f"Testing {client} behind {b[3]} -> {server} behind {a[3]}", flush=True)
    start_time = time.monotonic()
    server_env = dict(env, IROH_TEST_WAN=a[3], IROH_TEST_REMOTE_WAN=b[3])
    client_env = dict(env, IROH_TEST_WAN=b[3], IROH_TEST_REMOTE_WAN=a[3])
    with start(command(a, server, "serve"), server_env) as listener:
        identity, _, ticket = line(listener).split()
        result = run(*command(b, client, "dial", ticket), env=client_env, stdout=sp.PIPE, timeout=55)
        out, _ = listener.communicate(timeout=10)
        assert listener.returncode == 0
        local, remote = result.stdout.splitlines()
        assert remote == "peer " + identity and out.strip() == "peer " + local.split()[0]
        elapsed = time.monotonic() - start_time
        print(f"Two-NAT binary echo OK in {elapsed:.2f}s", flush=True)
        return elapsed


zones = itertools.count(100)


def remap(a, b, env, server, client=CPP, move_server=False, automatic=False):
    who = "server" if move_server else "client"
    print(f"Changing the {who} UDP mapping during a stream from {client} to {server}", flush=True)
    server_env = dict(env, IROH_TEST_WAN=a[3], IROH_TEST_REMOTE_WAN=b[3], IROH_TEST_SPLIT="1")
    client_env = dict(env, IROH_TEST_WAN=b[3], IROH_TEST_REMOTE_WAN=a[3], IROH_TEST_SPLIT="1")
    (server_env if move_server else client_env)["IROH_TEST_REMAP"] = "1"
    if automatic:
        (server_env if move_server else client_env)["IROH_TEST_MONITOR"] = "1"
    net = a if move_server else b
    with start(command(a, server, "serve"), server_env, interactive=True) as listener:
        identity, _, ticket = line(listener).decode().split()
        with start(command(b, client, "dial", ticket), client_env, interactive=True) as dialer:
            client_id = line(dialer).decode().split()[0]
            assert line(dialer).decode() == "peer " + identity
            assert line(listener).decode() == "peer " + client_id
            moving = listener if move_server else dialer
            action, old = line(moving).decode().split()
            assert action == "remap"
            zone = next(zones)
            port = 45000 + zone * 2
            if port == int(old):
                port += 1
            # A fresh conntrack zone gives existing UDP flows a new mapping.
            # Leave the relay's TCP connection in the original zone.
            run(*net[2], "nft", "-f", "-", input=f"""
table ip remap {{
    chain zone {{
        type filter hook prerouting priority raw; policy accept;
        ip saddr {net[1]} meta l4proto udp ct zone set {zone}
        ip daddr {net[3]} udp dport {port} ct zone set {zone}
        ip daddr {net[3]} udp dport {old} drop
    }}
    chain translate {{
        type nat hook postrouting priority srcnat - 5; policy accept;
        ip saddr {net[1]} meta l4proto udp counter snat to {net[3]}:{port}
    }}
}}
""")
            try:
                if automatic:
                    # A real address event on the isolated leaf, independent of
                    # the UDP rewrite on its separate NAT router.
                    run(*net[0], "ip", "addr", "add", "203.0.113.66/32", "dev", "lo")
                moving.stdin.write(f"{port}\n".encode())
                assert dialer.wait(timeout=20) == 0 and listener.wait(timeout=10) == 0
                trigger = "automatic" if automatic else "manual"
                print(f"Relearned mapping ({trigger}), verified new direct path and same-stream binary echo OK", flush=True)
            finally:
                if automatic:
                    run(*net[0], "ip", "addr", "del", "203.0.113.66/32", "dev", "lo")
                run(*net[2], "nft", "delete", "table", "ip", "remap")


@contextmanager
def block(a, b, quota):
    # Drop only traffic to the other NAT on this test router. Keep the
    # relay and address discovery service reachable throughout the test.
    limit = f"quota over {quota} kbytes" if quota else ""
    gateway = a[2]
    run(*gateway, "nft", "-f", "-", input=f"""
table ip disrupt {{
    chain peer {{
        meta l4proto udp {limit} counter drop
    }}
    chain forward {{
        type filter hook forward priority -5; policy accept;
        ip saddr {b[3]} jump peer
        ip daddr {b[3]} jump peer
    }}
}}
""")
    try:
        yield
        counters = run(*gateway, "nft", "list", "chain", "ip", "disrupt", "peer", capture_output=True).stdout
        assert "counter packets " in counters and "counter packets 0 " not in counters, counters
    finally:
        run(*gateway, "nft", "delete", "table", "ip", "disrupt")


def disrupt(a, b, env, server, client, quota):
    with block(a, b, quota):
        test = "IROH_TEST_LOSS" if quota else "IROH_TEST_BLOCKED"
        print(f"Blocking direct UDP after {quota} KiB", flush=True)
        return exchange(a, b, dict(env, **{test: "1"}), server, client)


def restore(a, b, env, server):
    print(f"Temporarily blocking direct UDP in one stream to {server}", flush=True)
    env = dict(env, IROH_TEST_SPLIT="1", IROH_TEST_RESTORE="1")
    with start(command(a, server, "serve"), env, interactive=True) as listener:
        identity, _, ticket = line(listener).decode().split()
        with start(command(b, CPP, "dial", ticket), env, interactive=True) as dialer:
            client_id = line(dialer).decode().split()[0]
            assert line(dialer).decode() == "peer " + identity
            assert line(listener).decode() == "peer " + client_id
            assert line(dialer) == b"cut"
            with block(a, b, 0):
                dialer.stdin.write(b"cut\n")
                assert line(dialer) == b"restore"
            dialer.stdin.write(b"restore\n")
            assert dialer.wait(timeout=20) == 0 and listener.wait(timeout=10) == 0
            print("Direct to relay to direct on one stream OK", flush=True)


@contextmanager
def topology():
    isolated()
    run(CPP, "interfaces", "127.0.0.1", timeout=15)
    with ExitStack() as stack:
        a = network(stack, 11, "192.0.2", "198.51.100")
        interfaces(a)
        b = network(stack, 22, "198.51.100", "192.0.2")
        folder = stack.enter_context(tempfile.TemporaryDirectory())
        ca = folder + "/local.der"
        relay = stack.enter_context(start([RUST, "relay", ca], dict(os.environ, IROH_TEST_RELAY_BIND=RELAY)))
        url = line(relay)
        assert url.startswith(f"https://{RELAY}:")
        env = dict(os.environ, IROH_TEST_RELAY=url, IROH_TEST_CA=ca, IROH_TEST_UPGRADE="1",
                   IROH_TEST_QAD_PORT=Path(ca + ".port").read_text())
        yield a, b, env


def main():
    with topology() as (a, b, env):
        exchange(a, b, env, CPP, CPP)
        exchange(a, b, env, RUST, CPP)
        exchange(a, b, env, CPP, RUST)
        print("Dual-stack wildcard preset with local relay and QAD", flush=True)
        wildcard = dict(env, IROH_TEST_PRESET="1")
        exchange(a, b, wildcard, RUST, CPP)
        exchange(a, b, wildcard, CPP, RUST)
        remap(a, b, env, CPP)
        remap(a, b, env, RUST)
        remap(a, b, env, CPP, RUST, move_server=True)
        remap(a, b, env, RUST, automatic=True)
        remap(a, b, env, CPP, RUST, move_server=True, automatic=True)
        restore(a, b, env, CPP)
        restore(a, b, env, RUST)
        disrupt(a, b, env, RUST, CPP, 0)
        # Vary how much data is outstanding while the receiver sends only ACKs.
        for limit in [32, 48, 64]:
            disrupt(a, b, dict(env, IROH_TEST_EARLY_LOSS="1"), CPP, RUST, limit)
        # Force the sender to make progress without waiting for a keepalive.
        for limit in [128, 256]:
            disrupt(a, b, dict(env, IROH_TEST_SENDER_LOSS="1"), RUST, CPP, limit)
        disrupt(a, b, env, CPP, CPP, 256)
        disrupt(a, b, env, RUST, CPP, 256)
        disrupt(a, b, env, CPP, RUST, 256)
        if os.getenv("IROH_TEST_REFERENCE_BASELINE"):
            disrupt(a, b, env, RUST, RUST, 256)


if __name__ == "__main__":
    main()
