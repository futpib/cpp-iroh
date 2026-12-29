"""Compare complete transfers with delay, jitter and loss on a disposable loopback."""

import json
import os
from types import SimpleNamespace

import bench
from nat import isolated, run


def counters():
    output = run("tc", "-j", "-s", "qdisc", "show", "dev", "lo", capture_output=True).stdout
    entry, = json.loads(output)
    assert entry["kind"] == "netem"
    return entry["drops"]


def main():
    isolated(forwarding=False)
    rust = os.environ["IROH_REFERENCE"]
    cpp = "build/bench"
    args = SimpleNamespace(address="127.0.0.1", mib=4, rounds=3)
    print("10 ms one-way delay, 1 ms jitter, 0.25% packet loss, three 4 MiB echoes per pair", flush=True)
    print(" #  Client  Server  Median echo (ms)  Median payload (MiB/s)  Drops", flush=True)
    for index, (client, server) in enumerate([(cpp, cpp), (cpp, rust), (rust, cpp), (rust, rust)], 1):
        run("tc", "qdisc", "add", "dev", "lo", "root", "netem",
            "delay", "10ms", "1ms", "loss", "0.25%", "seed", "123")
        latency, rate = bench.run(server, client, args)
        drops = counters()
        assert drops > 0 and latency >= 15000, "network impairment did not take effect"
        c = "C++" if client == cpp else "Rust"
        s = "C++" if server == cpp else "Rust"
        print(f"{index:2}  {c:<6}  {s:<6}  {latency / 1000:16.1f}  {rate:22.1f}  {drops:5}", flush=True)
        run("tc", "qdisc", "del", "dev", "lo", "root")


if __name__ == "__main__":
    main()
