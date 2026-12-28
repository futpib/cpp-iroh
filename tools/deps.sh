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
        git -C "$name" fetch --quiet --depth=1 "https://github.com/$repo.git" "$rev"
        git -C "$name" checkout --quiet --detach "$rev"
    fi
    git -C "$name" diff --quiet HEAD -- || { echo "Modified dependency $name" >&2; exit 1; }
}
fetch ngtcp2 ngtcp2/ngtcp2 5fcdec946ee8d1dcf1ebb55cb71ae6d228e28d5e # 1.27.1
fetch picotls h2o/picotls 599baf2fed416f9d2acad15eb99b5489c96492ce
fetch mlkem pq-code-package/mlkem-native 4d69d6b0358e678e3a694ea1bb8404a41770f68e # picotls submodule
fetch sodium jedisct1/libsodium b31e16007ab367999aa20228e6e47bb069dd0693 # 1.0.23

fetch blake3 BLAKE3-team/BLAKE3 8b829b697fa4cfe35de35e9aa8c20b56266cb091 # 1.8.3
fetch mbedtls Mbed-TLS/mbedtls 82e69999f91126589a28b70dd75b69fbcabe2711 # 3.6.8

mkdir -p generated/ngtcp2
sed -e 's/@PACKAGE_VERSION@/1.27.1/g' -e 's/@PACKAGE_VERSION_NUM@/0x011b01/g' \
    ngtcp2/lib/includes/ngtcp2/version.h.in > generated/ngtcp2/version.h

# Use picotls's bundled C provider throughout ngtcp2, including Initial
# packet protection. Its ECB implementation doesn't need an IV callback.
sed -e 's|picotls/openssl.h|picotls/minicrypto.h|' \
    -e 's/ptls_openssl_/ptls_minicrypto_/g' \
    -e 's/ptls_cipher_init(actx, NULL);/if (actx->do_init) ptls_cipher_init(actx, NULL);/' \
    ngtcp2/crypto/picotls/picotls.c > generated/ngtcp2_picotls.c

# FTLC 0.4.25 otherwise skips the indirect exchange callback when it
# sees differently qualified versions of this self-referential type.
sed 's/const struct st_ptls_key_exchange_algorithm_t/struct st_ptls_key_exchange_algorithm_t/g' \
    picotls/include/picotls.h > generated/picotls.h

mkdir -p objects
cd objects
rm -f ./*.o
compile=("${FTLC:-ftlc}" -c -include "$PWD/../../src/dependency-warnings.h")
n=../ngtcp2
p=../picotls
c=$p/deps/cifra/src
s=../sodium/src/libsodium
"${compile[@]}" -I../generated -I"$n/lib/includes" -I"$n/lib" -I"$n/crypto/includes" -I"$n/crypto" \
    -I"$p/include" -DHAVE_ARPA_INET_H -DHAVE_NETINET_IN_H -DHAVE_UNISTD_H \
    -DPTLS_OPENSSL_HAVE_CHACHA20_POLY1305 "$n"/lib/*.c "$n/crypto/shared.c" ../generated/ngtcp2_picotls.c
"${compile[@]}" -I../generated -I"$p/include" -I../mlkem/mlkem -DPTLS_MINICRYPTO_HAVE_X25519MLKEM768=1 -I"$c" -I"$c/ext" -Wno-shift-count-overflow \
    "$p"/lib/{picotls,hpke,pembase64}.c "$p"/lib/cifra/{x25519,x25519mlkem768,aes128,aes256,chacha20,random}.c \
    "$c"/{aes,blockwise,chash,curve25519,drbg,hmac,gcm,gf128,modes,poly1305,sha256,sha512}.c
"${compile[@]}" -I"$c" -I"$c/ext" -o cf_chacha20.o "$c/chacha20.c"
"${compile[@]}" -I"$s/include/sodium" -DCONFIGURED=1 -DHAVE_TI_MODE -DNATIVE_LITTLE_ENDIAN \
    "$s"/crypto_sign/ed25519/ref10/{keypair,open,sign}.c "$s/crypto_core/ed25519/ref10/ed25519_ref10.c" \
    "$s/crypto_hash/sha512/cp/hash_sha512_cp.c" "$s/crypto_core/ed25519/core_ed25519.c" "$s/crypto_verify/verify.c" "$s/sodium/utils.c"

"${compile[@]}" -DBLAKE3_NO_SSE2 -DBLAKE3_NO_SSE41 -DBLAKE3_NO_AVX2 -DBLAKE3_NO_AVX512 \
    ../blake3/c/{blake3,blake3_dispatch,blake3_portable}.c
# Keep mbedTLS object names distinct from picotls's bundled algorithms.
mkdir -p mbed
(
    cd mbed
    rm -f ./*.o
    "${compile[@]}" -I../../mbedtls/include -I../../mbedtls/library -I../../../src \
        -DMBEDTLS_USER_CONFIG_FILE='"mbed_config.h"' ../../mbedtls/library/*.c
    for obj in *.o; do mv "$obj" "../mbed_$obj"; done
)
{
    cat ../blake3/LICENSE_CC0 ../mbedtls/LICENSE
    cat "$n/COPYING" ../sodium/LICENSE
    head -n 21 "$p/lib/picotls.c"
    cat "$p/deps/cifra/COPYING" ../mlkem/LICENSE
} > ../NOTICES
