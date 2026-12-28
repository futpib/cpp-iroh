#include "tls.hpp"

#include <cstring>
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
constexpr uint16_t client_cert_type = 19;
constexpr uint8_t raw_key = PTLS_CERTIFICATE_TYPE_RAW_PUBLIC_KEY;

Tls& state(ptls_t* tls) {
    auto ref = static_cast<ngtcp2_crypto_conn_ref*>(*ptls_get_data_ptr(tls));
    return *static_cast<Tls*>(ref->user_data);
}

int select_alpn(ptls_on_client_hello_t*, ptls_t* tls, ptls_on_client_hello_parameters_t* hello) {
    auto& s = state(tls);
    for (size_t i = 0; i < hello->negotiated_protocols.count; ++i) {
        auto p = hello->negotiated_protocols.list[i];
        if (p.len == s.alpn.size() && !memcmp(p.base, s.alpn.data(), p.len))
            return ptls_set_negotiated_protocol(tls, s.alpn.data(), s.alpn.size());
    }
    s.failure = "ALPN mismatch";
    return PTLS_ALERT_NO_APPLICATION_PROTOCOL;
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
    auto& s = *static_cast<Tls*>(opaque);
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
    if (count != 1 || certs[0].len != sizeof(s.spki) || memcmp(certs[0].base, prefix, sizeof(prefix)))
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

// picotls handles server_certificate_type. Iroh also requires the client
// half of RFC 7250, alongside ngtcp2's QUIC transport parameters.
int collect(ptls_t* tls, ptls_handshake_properties_t* props, uint16_t type) {
    return type == client_cert_type || ngtcp2_crypto_picotls_collect_extension(tls, props, type);
}

int collected(ptls_t* tls, ptls_handshake_properties_t* props, ptls_raw_extension_t* exts) {
    bool ok = false;
    for (auto p = exts; p->type != UINT16_MAX; ++p) {
        if (p->type != client_cert_type) continue;
        auto d = p->data;
        if (ptls_is_server(tls))
            ok = d.len >= 2 && d.base[0] == d.len - 1 && memchr(d.base + 1, raw_key, d.len - 1);
        else
            ok = d.len == 1 && d.base[0] == raw_key;
    }
    if (!ok) return PTLS_ALERT_UNSUPPORTED_CERTIFICATE;
    return ngtcp2_crypto_picotls_collected_extensions(tls, props, exts);
}

} // namespace

void Tls::init(ngtcp2_conn* conn, Identity& local, bool server, std::string_view name,
               std::optional<EndpointId> pin) {
    static ptls_key_exchange_algorithm_t* exchanges[] = {&ptls_minicrypto_x25519mlkem768, &ptls_minicrypto_x25519, nullptr};
    static ptls_cipher_suite_t* suites[] = {&ptls_minicrypto_chacha20poly1305sha256, nullptr};
    static const uint16_t algos[] = {PTLS_SIGNATURE_ED25519, UINT16_MAX};
    static ptls_verify_certificate_t verifier{certificate, algos};
    static ptls_sign_certificate_t signer{sign};
    static ptls_on_client_hello_t hello{select_alpn};
    static uint8_t types[] = {1, raw_key};

    quic = conn;
    identity = &local;
    expected = pin;
    alpn = std::string(name);
    protocol = ptls_iovec_init(alpn.data(), alpn.size());
    memcpy(spki, prefix, sizeof(prefix));
    memcpy(spki + sizeof(prefix), local.id.bytes.data(), 32);
    cert = ptls_iovec_init(spki, sizeof(spki));
    config.random_bytes = ptls_minicrypto_random_bytes;
    config.get_time = &ptls_get_time;
    config.key_exchanges = exchanges;
    config.cipher_suites = suites;
    config.certificates.list = &cert;
    config.certificates.count = 1;
    config.use_raw_public_keys = 1;
    config.sign_certificate = &signer;
    config.verify_certificate = &verifier;
    if (server) {
        config.require_client_authentication = 1;
        config.on_client_hello = &hello;
        ngtcp2_crypto_picotls_configure_server_context(&config);
    } else {
        ngtcp2_crypto_picotls_configure_client_context(&config);
    }
    ctx.ptls = server ? ptls_server_new(&config) : ptls_client_new(&config);
    if (!ctx.ptls) throw Error("TLS allocation failed");
    ref.get_conn = [](ngtcp2_crypto_conn_ref* r) { return static_cast<Tls*>(r->user_data)->quic; };
    ref.user_data = this;
    *ptls_get_data_ptr(ctx.ptls) = &ref;
    ngtcp2_conn_set_tls_native_handle(conn, &ctx);
    auto& props = ctx.handshake_properties;
    props.additional_extensions = extensions;
    extensions[0].type = extensions[2].type = UINT16_MAX;
    extensions[1].type = client_cert_type;
    extensions[1].data = server ? ptls_iovec_init(types + 1, 1) : ptls_iovec_init(types, 2);
    if (server) {
        if (ngtcp2_crypto_picotls_configure_server_session(&ctx)) throw Error("TLS server setup failed");
    } else {
        if (ngtcp2_crypto_picotls_configure_client_session(&ctx, conn)) throw Error("TLS client setup failed");
        props.client.negotiated_protocols.list = &protocol;
        props.client.negotiated_protocols.count = 1;
    }
    props.collect_extension = collect;
    props.collected_extensions = collected;
}

bool Tls::authenticated() const {
    auto p = ptls_get_negotiated_protocol(ctx.ptls);
    return verified && signed_local && p && alpn == p;
}

Tls::~Tls() {
    if (ctx.ptls) ptls_free(ctx.ptls);
    ngtcp2_crypto_picotls_deconfigure_session(&ctx);
}

}
