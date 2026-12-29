"""Measure verified stream round trips over loopback on a single connection."""

import argparse
import os
import select
import statistics
import subprocess as sp

import measurements


def run(server, client, args):
    env = dict(os.environ, TOKIO_WORKER_THREADS="2")
    options = ["bench", str(args.mib), str(args.rounds), args.address]
    with sp.Popen([server, *options], env=env, stdout=sp.PIPE, text=True) as listener:
        try:
            if not select.select([listener.stdout], [], [], 15)[0]:
                raise TimeoutError("benchmark listener did not start")
            ticket = listener.stdout.readline().strip()
            if not ticket.startswith("endpoint"):
                raise RuntimeError("missing benchmark ticket")
            output = sp.check_output([client, *options, ticket], text=True, env=env,
                                     timeout=60 + 30 * args.rounds)
            if listener.wait(timeout=15) != 0:
                raise RuntimeError("benchmark server failed")
        finally:
            if listener.poll() is None:
                listener.kill()
    samples = {"ping": [], "bulk": []}
    for line in output.splitlines():
        kind, ns = line.split()
        samples[kind].append(int(ns))
    if len(samples["ping"]) != 50 or len(samples["bulk"]) != args.rounds:
        raise RuntimeError("missing timing samples")
    latency = statistics.median(samples["ping"]) / 1000
    rate = args.mib * 2 * 1e9 / statistics.median(samples["bulk"])
    return latency, rate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mib", type=int, default=8)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--address", choices=["127.0.0.1", "::1"], default="127.0.0.1")
    args = parser.parse_args()
    if not 1 <= args.mib <= 256 or not 1 <= args.rounds <= 100:
        parser.error("use 1 to 256 MiB and 1 to 100 rounds")
    cpp = "build/bench"
    rust = os.getenv("IROH_REFERENCE", "build/reference/target/release/iroh-reference")
    print(f"Loopback {args.address}, 50 x 64-byte echoes, {args.rounds} x {args.mib} MiB each way")
    print(" #  Client  Server  Median echo (us)  Median payload (MiB/s)")
    rows = []
    for index, (client, server) in enumerate([(cpp, cpp), (cpp, rust), (rust, cpp), (rust, rust)], 1):
        latency, rate = run(server, client, args)
        c = "C++" if client == cpp else "Rust"
        s = "C++" if server == cpp else "Rust"
        rows.append(dict(client=c, server=s, echo_us=latency, mib_s=rate))
        print(f"{index:2}  {c:<6}  {s:<6}  {latency:16.1f}  {rate:22.1f}", flush=True)
    measurements.save(dict(vars(args), rows=rows))


if __name__ == "__main__":
    main()
