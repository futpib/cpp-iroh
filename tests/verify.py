"""Verify a fresh copy of the Git-tracked tree using only local services."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import tempfile
import time

import report


def output(*args):
    return sp.check_output(args, text=True).strip()


def revision(repo):
    commit = output("git", "-C", repo, "rev-parse", "HEAD")
    dirty = output("git", "-C", repo, "status", "--porcelain", "--untracked-files=no")
    return commit + (" (modified)" if dirty else "")


def tracked_copy(dest):
    # Take working copies, so changes to tracked files can be tested before commit.
    for name in sp.check_output(["git", "ls-files", "-z"]).split(b"\0"):
        if name:
            path = Path(os.fsdecode(name))
            if path.is_file():
                (dest / path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, dest / path)


def run(folder, source, name, target, extra, env):
    # The Rust executables are built once before isolation. Do not run Cargo
    # from the fresh tree or accidentally rebuild a debug benchmark peer.
    cmd = ["bwrap", "--unshare-user", "--unshare-net", "--ro-bind", "/", "/",
           "--dev", "/dev", "--proc", "/proc", "--bind", source.parent, source.parent,
           "--bind", folder, folder, "--chdir", source, "--",
           "make", "-s", "-j4", "-o", "reference", "-o", "reference-checkout",
           "-o", "reference-release",
           f"CHECKOUT={Path.cwd()}/build/reference/target/debug/iroh-reference",
           f"RELEASE={Path.cwd()}/build/reference/target/release/iroh-reference",
           target, *extra]
    log = folder / f"{name}.log"
    settings = dict(env, IROH_TEST_RESULTS=str(folder / f"{name}.json"))
    start = time.monotonic()
    with log.open("w", buffering=1) as out, sp.Popen(
            cmd, env=settings, stdout=sp.PIPE, stderr=sp.STDOUT, text=True, errors="replace") as proc:
        for line in proc.stdout:
            out.write(line)
            if "new identities, original stream active" in line or (name == "recovery" and " passed " in line):
                print(f"  {line.rstrip()}")
        status = proc.wait()
    elapsed = round(time.monotonic() - start, 2)
    if status:
        print("\n".join(log.read_text(errors="replace").splitlines()[-20:]))
        raise SystemExit(f"{target} failed with status {status}. See {log}")
    print(f"  Passed in {elapsed:.2f} seconds")
    return elapsed


def main():
    if not __debug__:
        raise SystemExit("Python assertions are required for verification")
    rust = Path(os.environ.get("IROH_SRC", "../iroh")).resolve()
    compiler = os.environ.get("FTLC", "ftlc")
    locked = output("cargo", "pkgid", "--offline", "--locked", "--manifest-path",
                    "tests/reference/Cargo.toml", "iroh")
    if not locked.startswith("registry+") or "#iroh@" not in locked:
        raise SystemExit(f"Expected locked Iroh from the registry, got {locked}")
    now = datetime.now(timezone.utc)
    meta = dict(started=now.isoformat(timespec="seconds"), revision=revision("."),
                rust=revision(rust), release=locked.split("#iroh@")[1],
                rustc=output("rustc", "--version"), ftlc=output(compiler, "--version"),
                clang=output("clang++", "--version").splitlines()[0], passed={})
    if prefix := os.getenv("IROH_TEST_PREFIX"):
        meta["prefix"] = str(Path(prefix).resolve(strict=True))
    root = Path.cwd() / "build/verification"
    root.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(dir=root, prefix=now.strftime("%Y%m%dT%H%M%SZ-")))
    print(f"Verification logs in {folder}")
    (folder / "run.json").write_text(json.dumps(meta, indent=2) + "\n")
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp, "source")
        tracked_copy(source)
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("IROH_TEST_") and k not in ("MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES")}
        env.update(TMPDIR=tmp, IROH_TEST_SOURCE_CACHE=str(Path.cwd() / "build"),
                   IROH_REFERENCE=str(Path.cwd() / "tests/reference/target/debug/iroh-reference"),
                   IROH_TEST_ORIGINAL_SOURCE=str(Path.cwd()),
                   IROH_TEST_REQUIRE_BATCHING="1", IROH_TEST_HIDE_SOURCE="1",
                   IROH_TEST_RELAY_IDLE="1", IROH_TEST_REFERENCE_BASELINE="1",
                   IROH_TEST_NETEM_SEEDS=",".join(map(str, report.SEEDS)))
        stages = list(report.stages(meta))
        for index, (name, (title, target, *extra)) in enumerate(stages, 1):
            print(f"[{index}/{len(stages)}] {title} ({name}.log)")
            settings = dict(env, IROH_TEST_PREFIX=meta["prefix"]) if name == "existing" else env
            meta["passed"][name] = run(folder, source, name, target, extra, settings)
            (folder / "run.json").write_text(json.dumps(meta, indent=2) + "\n")
    print(f"Verification passed. Report in {report.generate(folder)}")


if __name__ == "__main__":
    main()
