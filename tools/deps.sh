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

mkdir -p objects
cd objects
rm -f ./*.o
compile=(bash "$PWD/../../tools/compile.sh" -include "$PWD/../../src/dependency-warnings.h")
# Disable unused picotls event logging. Its lazy log points are shared by endpoint threads.
q=../quic
p=../picotls
c=$p/deps/cifra/src
s=../sodium/src/libsodium
"${compile[@]}" -I../generated -I"$p/include" -I"$q" -D_GNU_SOURCE \
    -DPTLS_WITHOUT_OPENSSL -DPTLS_HAVE_LOG=0 -DPTLS_MINICRYPTO_HAVE_X25519MLKEM768=1 \
    "$q"/{bbr,bbr1,bytestream,cc_common,cubic,c4,ech,error_names,fastcc,frames,frame_names,intformat}.c \
    "$q"/{logger,logwriter,loss_recovery,newreno,pacing,packet,packet_names,paths,performance_log,picohash}.c \
    "$q"/{picoquic_lb,picoquic_ptls_minicrypto,picosocks,picorbtree,picosplay,port_blocking,prague,qmux,quicctx}.c \
    "$q"/{register_all_cc_algorithms,sacks,scone,sender,siphash,spinbit,streams,ticket_store,timing}.c \
    "$q"/{token_store,tls_api,tp_names,transport,unified_log,util}.c
mv transport.o quic_transport.o
"${compile[@]}" -I../generated -I"$p/include" -I../mlkem/mlkem -DPTLS_HAVE_LOG=0 -DPTLS_MINICRYPTO_HAVE_X25519MLKEM768=1 -I"$c" -I"$c/ext" -Wno-shift-count-overflow \
    -I"$p/lib" ../generated/picotls.c "$p"/lib/{hpke,pembase64,fusion}.c "$p"/lib/cifra/{x25519,x25519mlkem768,aes128,aes256,chacha20,random}.c \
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
    cat ../picoquic/LICENSE ../sodium/LICENSE
    head -n 21 "$p/lib/picotls.c"
    head -n 21 "$p/lib/fusion.c"
    cat "$p/deps/cifra/COPYING" ../mlkem/LICENSE
} > ../NOTICES
