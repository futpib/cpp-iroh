"""Repeat the C++ client to Rust server UDP cutoff test without retrying failures."""

import statistics
import subprocess as sp
import traceback

import measurements
import nat


CASES = {
    "ftlc": ("build/peer", [256] * 50),
    "no-keepalive": ("build/peer", [128, 192, 256, 144, 224] * 5),
    "asan": ("build/sanitizers/asan/peer", [256] * 25),
}


def main():
    results = {}
    failed = 0
    with nat.topology() as (a, b, env):
        env.pop("IROH_TEST_SENDER_LOSS", None)
        for name, (binary, cutoffs) in CASES.items():
            settings = env.copy()
            if name == "no-keepalive":
                settings["IROH_TEST_SENDER_LOSS"] = "1"
            times = []
            for index, cutoff in enumerate(cutoffs, 1):
                print(f"{name} transfer {index}/{len(cutoffs)}", flush=True)
                try:
                    elapsed = nat.disrupt(a, b, settings, nat.RUST, binary, cutoff)
                except (RuntimeError, TimeoutError, sp.SubprocessError, AssertionError):
                    traceback.print_exc()
                    failed += 1
                    elapsed = None
                times.append(elapsed)
            results[name] = {"cutoffs_kib": cutoffs, "seconds": times}
            passed = [t for t in times if t is not None]
            print(f"{name} passed {len(passed)}/{len(times)}", flush=True)
            if passed:
                print(f"Median {statistics.median(passed):.2f}s, longest {max(passed):.2f}s", flush=True)
    measurements.save(results)
    if failed:
        raise SystemExit(f"{failed} recovery transfers failed")


if __name__ == "__main__":
    main()
