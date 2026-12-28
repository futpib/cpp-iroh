#!/usr/bin/env bash
# Build the same peer against a checkout without changing its manifest or lockfile.
set -euo pipefail
repo=$(realpath "${IROH_SRC:-../iroh}")
echo "Checking against $(git -C "$repo" rev-parse HEAD)"
mkdir -p build/reference
cp -r tests/reference/{src,Cargo.toml,Cargo.lock} build/reference/
args=()
for name in iroh iroh-base iroh-dns iroh-relay; do
    args+=(--config "patch.crates-io.$name.path='$repo/$name'")
done
CARGO_PROFILE_DEV_DEBUG=0 cargo build --manifest-path build/reference/Cargo.toml "${args[@]}"
export IROH_REFERENCE=build/reference/target/debug/iroh-reference
python3 tests/interop.py
python3 tests/discovery.py
