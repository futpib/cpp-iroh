#!/usr/bin/env bash
set -euo pipefail
mkdir -p build
cd build

fetch() {
    local name=$1 repo=$2 rev=$3
    if ! test -d "$name/.git"; then
        git init --quiet "$name"
    fi
    if [[ $(git -C "$name" rev-parse --verify HEAD 2>/dev/null || true) != "$rev" ]]; then
        local url="https://github.com/$repo.git"
        if [[ -n ${IROH_TEST_SOURCE_CACHE:-} ]]; then
            url="file://$IROH_TEST_SOURCE_CACHE/$name"
        fi
        git -C "$name" fetch --quiet --depth=1 "$url" "$rev"
        git -C "$name" checkout --quiet --detach "$rev"
    fi
    git -C "$name" diff --quiet HEAD -- || { echo "Modified dependency $name" >&2; exit 1; }
}
fetch picoquic private-octopus/picoquic 10be0f5b8187136f868c94a980be18c9f7461806
fetch picotls h2o/picotls 599baf2fed416f9d2acad15eb99b5489c96492ce
fetch mlkem pq-code-package/mlkem-native 4d69d6b0358e678e3a694ea1bb8404a41770f68e # picotls submodule
fetch sodium jedisct1/libsodium b31e16007ab367999aa20228e6e47bb069dd0693 # 1.0.23

fetch blake3 BLAKE3-team/BLAKE3 8b829b697fa4cfe35de35e9aa8c20b56266cb091 # 1.8.3
fetch mbedtls Mbed-TLS/mbedtls 82e69999f91126589a28b70dd75b69fbcabe2711 # 3.6.8

mkdir -p generated
mkdir -p quic
cp picoquic/picoquic/*.[ch] quic/
patch --silent --ignore-whitespace --fuzz=0 -d quic -p1 < ../tools/picoquic.patch

cp picotls/include/picotls.h picotls/lib/picotls.c generated/
patch --silent -d generated -p1 < ../tools/picotls.patch

# FTLC 0.4.25 otherwise skips the indirect exchange callback when it
# sees differently qualified versions of this self-referential type.
sed -i 's/const struct st_ptls_key_exchange_algorithm_t/struct st_ptls_key_exchange_algorithm_t/g' \
    generated/picotls.h

{
    cat blake3/LICENSE_CC0 mbedtls/LICENSE
    cat picoquic/LICENSE sodium/LICENSE
    head -n 21 "picotls/lib/picotls.c"
    head -n 21 "picotls/lib/fusion.c"
    cat "picotls/deps/cifra/COPYING" mlkem/LICENSE
} > NOTICES.tmp
mv NOTICES.tmp NOTICES
