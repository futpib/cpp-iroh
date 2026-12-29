#!/usr/bin/env bash
# Compile the same dependency sources for the FTLC library and Clang tests.
set -euo pipefail
case $1 in
    ftlc)
        objects=build/objects
        deps=..
        compile=(bash "$PWD/tools/compile.sh" -include "$PWD/src/dependency-warnings.h")
        fusion=()
        ;;
    asan|tsan)
        objects=build/sanitizers/$1/deps
        deps=../../..
        if [[ $1 == asan ]]; then sanitizer=address; else sanitizer=thread; fi
        compile=(clang -O1 -g -fno-omit-frame-pointer -fsanitize="$sanitizer" -ffunction-sections -fdata-sections -c)
        # Enable the SIMD intrinsics only for the CPU-dispatched Fusion unit.
        fusion=(-mavx2 -maes -mpclmul -mvaes -mvpclmulqdq)
        ;;
    *) echo "invalid build mode: $1" >&2; exit 2 ;;
esac
mkdir -p "$objects"
cd "$objects"
rm -f ./*.o
# Disable unused picotls event logging. Its lazy log points are shared by endpoint threads.
q=$deps/quic
p=$deps/picotls
c=$p/deps/cifra/src
s=$deps/sodium/src/libsodium
"${compile[@]}" -I"$deps/generated" -I"$p/include" -I"$q" -D_GNU_SOURCE \
    -DPTLS_WITHOUT_OPENSSL -DPTLS_HAVE_LOG=0 -DPTLS_MINICRYPTO_HAVE_X25519MLKEM768=1 \
    "$q"/{bbr,bbr1,bytestream,cc_common,cubic,c4,ech,error_names,fastcc,frames,frame_names,intformat}.c \
    "$q"/{logger,logwriter,loss_recovery,newreno,pacing,packet,packet_names,paths,performance_log,picohash}.c \
    "$q"/{picoquic_lb,picoquic_ptls_minicrypto,picosocks,picorbtree,picosplay,port_blocking,prague,qmux,quicctx}.c \
    "$q"/{register_all_cc_algorithms,sacks,scone,sender,siphash,spinbit,streams,ticket_store,timing}.c \
    "$q"/{token_store,tls_api,tp_names,transport,unified_log,util}.c
mv transport.o quic_transport.o
"${compile[@]}" -I"$deps/generated" -I"$p/include" -DPTLS_HAVE_LOG=0 "${fusion[@]}" "$p/lib/fusion.c"
"${compile[@]}" -I"$deps/generated" -I"$p/include" -I"$deps/mlkem/mlkem" -DPTLS_HAVE_LOG=0 -DPTLS_MINICRYPTO_HAVE_X25519MLKEM768=1 -I"$c" -I"$c/ext" -Wno-shift-count-overflow \
    -I"$p/lib" "$deps/generated/picotls.c" "$p"/lib/{hpke,pembase64}.c "$p"/lib/cifra/{x25519,x25519mlkem768,aes128,aes256,chacha20,random}.c \
    "$c"/{aes,blockwise,chash,curve25519,drbg,hmac,gcm,gf128,modes,poly1305,sha256,sha512}.c
"${compile[@]}" -I"$c" -I"$c/ext" -o cf_chacha20.o "$c/chacha20.c"
"${compile[@]}" -I"$s/include/sodium" -DCONFIGURED=1 -DHAVE_TI_MODE -DNATIVE_LITTLE_ENDIAN \
    "$s"/crypto_sign/ed25519/ref10/{keypair,open,sign}.c "$s/crypto_core/ed25519/ref10/ed25519_ref10.c" \
    "$s/crypto_hash/sha512/cp/hash_sha512_cp.c" "$s/crypto_core/ed25519/core_ed25519.c" "$s/crypto_verify/verify.c" "$s/sodium/utils.c"

"${compile[@]}" -DBLAKE3_NO_SSE2 -DBLAKE3_NO_SSE41 -DBLAKE3_NO_AVX2 -DBLAKE3_NO_AVX512 \
    "$deps/blake3/c"/{blake3,blake3_dispatch,blake3_portable}.c
# Keep mbedTLS object names distinct from picotls's bundled algorithms.
mkdir -p mbed
(
    cd mbed
    deps=../$deps
    rm -f ./*.o
    "${compile[@]}" -I"$deps/mbedtls/include" -I"$deps/mbedtls/library" -I"$deps/../src" \
        -DMBEDTLS_USER_CONFIG_FILE='"mbed_config.h"' "$deps/mbedtls/library"/*.c
    for obj in *.o; do mv "$obj" "../mbed_$obj"; done
)
