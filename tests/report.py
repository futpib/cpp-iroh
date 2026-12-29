"""Render a completed verification run from its saved metadata and measurements."""

import argparse
import json
import math
from pathlib import Path
import statistics

from recovery import CASES


SEEDS = [123, 234, 345, 456, 567]
STAGES = {
    "release": ("Clean FTLC build, native tests and locked Rust release", "test"),
    "checkout": ("Rust checkout interoperability", "test-checkout"),
    "installed": ("Relocated package with source hidden", "test-installed"),
    "nat": ("NAT traversal, mapping changes, failover and Rust control", "test-nat"),
    "asan": ("Clang AddressSanitizer and UndefinedBehaviorSanitizer", "test-asan"),
    "tsan": ("Clang ThreadSanitizer", "test-tsan"),
    "recovery": ("Direct UDP cutoff stress test", "test-recovery"),
    "churn": ("4,224 identities with one retained relay stream", "test-churn"),
    "ipv4": ("IPv4 loopback", "bench", "BENCH_ARGS=--mib 16 --rounds 7"),
    "ipv6": ("IPv6 loopback", "bench", "BENCH_ARGS=--address ::1 --mib 16 --rounds 7"),
    "sustained": ("25 GiB sustained IPv4", "bench", "BENCH_ARGS=--mib 64 --rounds 50"),
    "impaired": ("Delay, jitter and loss", "test-impaired"),
}
PAIRS = [(a, b) for a in ("C++", "Rust") for b in ("C++", "Rust")]
CLIENTS = {"ftlc": "FTLC", "no-keepalive": "FTLC with keepalives disabled",
           "asan": "Clang with ASan and UBSan"}


def stages(run):
    for name, stage in STAGES.items():
        yield name, stage
        if name == "installed" and run.get("prefix"):
            yield "existing", ("Existing installation with source hidden", "test-installed")


def read(folder, name):
    return json.loads((folder / f"{name}.json").read_text())


def positive(value):
    return type(value) in (int, float) and math.isfinite(value) and value > 0


def benchmark(folder, name, address, mib, rounds):
    data = read(folder, name)
    if (data["address"], data["mib"], data["rounds"]) != (address, mib, rounds):
        raise ValueError(f"unexpected {name} workload")
    rows = data["rows"]
    if [(r["client"], r["server"]) for r in rows] != PAIRS:
        raise ValueError(f"incomplete {name} results")
    if any(not positive(r["mib_s"]) or not positive(r["echo_us"]) for r in rows):
        raise ValueError(f"invalid {name} measurement")
    if name == "impaired" and (data["seeds"] != SEEDS or any(
            type(r["drops"]) is not int or r["drops"] < len(SEEDS) or r["echo_us"] < 15000 for r in rows)):
        raise ValueError("invalid network impairment results")
    return [r["mib_s"] for r in rows]


def generate(folder):
    run = read(folder, "run")
    lines = [
        "# cpp-iroh verification", "",
        f"Started {run['started']} with `{run['ftlc']}`, `{run['clang']}` and `{run['rustc']}`.",
        f"Tested cpp-iroh `{run['revision']}` against the locked Iroh {run['release']} release "
        f"and the Rust checkout at `{run['rust']}`.",
        "All transfers used isolated local Linux networks. These tests do not measure public network performance.",
        "", "## Completed checks", "",
        "| # | Check and log | Seconds |", "|---|---|---:|",
    ]
    for i, (name, (title, *_)) in enumerate(stages(run), 1):
        seconds = run["passed"].get(name)
        log = folder / f"{name}.log"
        if not positive(seconds) or not log.is_file() or not log.stat().st_size:
            raise ValueError(f"missing completed stage {name}")
        lines.append(f"| {i} | [{title}]({name}.log) | {seconds:.2f} |")

    lines.extend([
        "", "## C++ client to Rust server after loss of direct UDP", "",
        "Times cover startup through the verified 1 MiB echo, unidirectional stream and datagram exchange.",
        "The [individual results](recovery.json) include each cutoff and duration.", "",
        "| # | Client and cutoff | Passed | Median seconds | Longest seconds |",
        "|---|---|---:|---:|---:|",
    ])
    recovery = read(folder, "recovery")
    for i, (name, (_, cutoffs)) in enumerate(CASES.items(), 1):
        sample = recovery[name]
        times = sample["seconds"]
        if (sample["cutoffs_kib"] != cutoffs or len(times) != len(cutoffs)
                or not all(map(positive, times))):
            raise ValueError(f"failed or incomplete recovery group {name}")
        sizes = ", ".join(map(str, sorted(set(cutoffs))))
        lines.append(f"| {i} | {CLIENTS[name]}, {sizes} KiB | {len(times)}/{len(cutoffs)} | "
                     f"{statistics.median(times):.2f} | {max(times):.2f} |")

    rates = [benchmark(folder, "ipv4", "127.0.0.1", 16, 7),
             benchmark(folder, "ipv6", "::1", 16, 7),
             benchmark(folder, "sustained", "127.0.0.1", 64, 50),
             benchmark(folder, "impaired", "127.0.0.1", 4, 3)]
    lines.extend([
        "", "## Median payload throughput in MiB/s", "",
        "Each echo uses a new bidirectional stream. Throughput counts both directions. "
        "The client verifies every reply outside the timed interval.", "",
        "| # | Client | Server | IPv4 | IPv6 | Sustained IPv4 | Delay and loss |",
        "|---|---|---|---:|---:|---:|---:|",
    ])
    for i, (client, server) in enumerate(PAIRS):
        row = " | ".join(f"{column[i]:.1f}" for column in rates)
        lines.append(f"| {i+1} | {client} | {server} | {row} |")
    lines.extend([
        "", "- [IPv4](ipv4.json) and [IPv6](ipv6.json) used seven 16 MiB requests per pair.",
        "- [Sustained](sustained.json) used fifty 64 MiB requests per pair, totaling 25 GiB "
        "with responses and the Rust-only baseline.",
        "- [Delay and loss](impaired.json) used 10 ms each way, 1 ms jitter and 0.25% configured "
        "loss. Rates are medians across five seeds, each with three 4 MiB echoes per pair.",
    ])
    path = folder / "report.md"
    path.write_text("\n".join(lines) + "\n")
    return path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        print(generate(args.directory))
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.error(f"cannot generate a complete report for {args.directory} ({error})")
