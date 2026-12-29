#!/usr/bin/env bash
# Build the same peer against a checkout without changing its manifest or lockfile.
set -euo pipefail
repo=$(realpath "${IROH_SRC:-../iroh}")
revision=$(git -C "$repo" rev-parse HEAD)
echo "Checking against $revision"
mkdir -p build/reference
cp -r --preserve=timestamps tests/reference/{src,Cargo.toml,Cargo.lock} build/reference/
args=(--manifest-path build/reference/Cargo.toml)
crates=(iroh iroh-base iroh-dns iroh-relay)
for name in "${crates[@]}"; do
    args+=(--config "patch.crates-io.$name.path='$repo/$name'")
done
CARGO_PROFILE_DEV_DEBUG=0 cargo build "${args[@]}" --target-dir build/reference/target "$@"
# Cargo can leave a path override unused if the checkout has a different version.
for name in "${crates[@]}"; do
    package=$(cargo pkgid --offline --locked "${args[@]}" "$name")
    if [[ $package != path+file://* ]]; then
        echo "Expected $name from $repo, got $package" >&2
        exit 1
    fi
done
