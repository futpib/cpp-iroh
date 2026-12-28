#include "tls.hpp"

#include <cstdlib>
#include <cstring>
#include <picoquic_internal.h>
#include <picoquic_crypto_provider_api.h>
#include <crypto_sign_ed25519.h>
#include <utils.h>

namespace iroh::detail {

Identity::Identity(std::optional<Seed>& seed) {
    if (!seed) {
        seed.emplace();
        ptls_minicrypto_random_bytes(seed->data(), seed->size());
    }
    crypto_sign_ed25519_seed_keypair(id.bytes.data(), secret, seed->data());
    sodium_memzero(seed->data(), seed->size());
}

Identity::~Identity() {
    sodium_memzero(secret, sizeof(secret));
}

namespace {

// RFC 8410 SubjectPublicKeyInfo with a 32-byte Ed25519 key.
constexpr uint8_t prefix[] = {0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0};
Auth& state(ptls_t* tls) {
    return auth_for(static_cast<picoquic_cnx_t*>(*ptls_get_data_ptr(tls)));
}

int sign(ptls_sign_certificate_t*, ptls_t* tls, ptls_async_job_t**, uint16_t* selected,
         ptls_buffer_t* out, ptls_iovec_t input, const uint16_t* algos, size_t count) {
    for (size_t i = 0; i < count; ++i) {
        if (algos[i] != PTLS_SIGNATURE_ED25519) continue;
        if (ptls_buffer_reserve(out, 64) != 0) return PTLS_ERROR_NO_MEMORY;
        if (crypto_sign_ed25519_detached(out->base + out->off, nullptr, input.base,
                                         input.len, state(tls).identity->secret) != 0)
            return PTLS_ALERT_INTERNAL_ERROR;
        *selected = PTLS_SIGNATURE_ED25519;
        out->off += 64;
        state(tls).signed_local = true;
        return 0;
    }
    return PTLS_ALERT_HANDSHAKE_FAILURE;
}

int verify(void* opaque, uint16_t algo, ptls_iovec_t data, ptls_iovec_t signature) {
    if (!data.base && !signature.base) return 0; // picotls cleanup
    auto& s = *static_cast<Auth*>(opaque);
    if (algo != PTLS_SIGNATURE_ED25519 || signature.len != 64 ||
        crypto_sign_ed25519_verify_detached(signature.base, data.base, data.len, s.peer.bytes.data())) {
        s.failure = "invalid peer signature";
        return PTLS_ALERT_DECRYPT_ERROR;
    }
    s.verified = true;
    return 0;
}

int certificate(ptls_verify_certificate_t*, ptls_t* tls, const char*, decltype(&verify)* callback,
                void** opaque, ptls_iovec_t* certs, size_t count) {
    auto& s = state(tls);
    if (count != 1 || certs[0].len != sizeof(prefix) + 32 || memcmp(certs[0].base, prefix, sizeof(prefix)))
        return PTLS_ALERT_BAD_CERTIFICATE;
    memcpy(s.peer.bytes.data(), certs[0].base + sizeof(prefix), 32);
    if (s.expected && !(s.peer == *s.expected)) {
        s.failure = "peer endpoint ID mismatch";
        return PTLS_ALERT_BAD_CERTIFICATE;
    }
    *callback = verify;
    *opaque = &s;
    return 0;
}

}

ptls_t* tls_handle(picoquic_cnx_t* conn) {
    return static_cast<picoquic_tls_ctx_t*>(conn->tls_ctx)->tls;
}

void configure_tls(picoquic_quic_t* quic, Identity& identity) {
    static const uint16_t algos[] = {PTLS_SIGNATURE_ED25519, UINT16_MAX};
    static ptls_verify_certificate_t verifier{certificate, algos};
    auto config = static_cast<ptls_context_t*>(quic->tls_master_ctx);
    config->use_raw_public_keys = 1;
    config->require_client_authentication = 1;
    picoquic_set_verify_certificate_callback(quic, &verifier, nullptr);
    picoquic_set_client_cert_verification_policy(quic, 1);
    // picoquic owns these allocations and releases them with the TLS context.
    config->sign_certificate = static_cast<ptls_sign_certificate_t*>(malloc(sizeof(ptls_sign_certificate_t)));
    auto cert = static_cast<ptls_iovec_t*>(calloc(1, sizeof(ptls_iovec_t)));
    config->certificates.list = cert;
    if (!config->sign_certificate || !cert) throw Error("TLS allocation failed");
    config->sign_certificate->cb = sign;
    cert->len = sizeof(prefix) + 32;
    cert->base = static_cast<uint8_t*>(malloc(cert->len));
    if (!cert->base) throw Error("certificate allocation failed");
    config->certificates.count = 1;
    memcpy(cert->base, prefix, sizeof(prefix));
    memcpy(cert->base + sizeof(prefix), identity.id.bytes.data(), 32);
    if (picoquic_set_cipher_suite(quic, PICOQUIC_CHACHA20_POLY1305_SHA256))
        throw Error("TLS cipher unavailable");
}

}
