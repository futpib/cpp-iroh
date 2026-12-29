#include "tls.hpp"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <picoquic_internal.h>
#include <picoquic_crypto_provider_api.h>
#include <picotls/fusion.h>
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

Ticket::~Ticket() {
    if (!data.empty()) sodium_memzero(data.data(), data.size());
    sodium_memzero(handle.data(), handle.size());
}

void Tickets::clear() {
    issued.clear();
    received.clear();
}

void Tickets::prune() {
    auto now = picoquic_current_time();
    auto prune_list = [now](auto& list, size_t limit) {
        for (auto it = list.begin(); it != list.end();) {
            if ((*it)->expires <= now) it = list.erase(it);
            else ++it;
        }
        while (list.size() > limit) list.pop_front();
    };
    prune_list(issued, max_issued);
    prune_list(received, max_received);
}

bool Auth::authenticated(ptls_t* tls) const {
    if (failure || !ptls_handshake_is_complete(tls) || peer == identity->id ||
        (expected && !(peer == *expected))) return false;
    if (ptls_is_psk_handshake(tls)) return resumed_peer && peer == *resumed_peer;
    return verified && signed_local;
}

void Auth::resume(picoquic_cnx_t* c, const std::string& alpn, bool early) {
    tickets->prune();
    auto& list = tickets->received;
    for (auto it = list.begin(); it != list.end(); ++it) {
        auto& ticket = **it;
        if (!expected || !(ticket.peer == *expected) || ticket.alpn != alpn) continue;
        offered = std::move(*it);
        list.erase(it);
        peer = offered->peer;
        resumed_peer = peer;
        auto ctx = static_cast<picoquic_tls_ctx_t*>(c->tls_ctx);
        auto& props = ctx->handshake_properties.client;
        props.session_ticket = ptls_iovec_init(offered->data.data(), offered->data.size());
        if (early && offered->early) {
            props.max_early_data_size = &c->max_early_data_size;
            auto& remote = c->remote_parameters;
            auto& saved = offered->limits;
            remote.initial_max_data = saved.initial_max_data;
            remote.initial_max_stream_data_bidi_local = saved.initial_max_stream_data_bidi_local;
            remote.initial_max_stream_data_bidi_remote = saved.initial_max_stream_data_bidi_remote;
            remote.initial_max_stream_data_uni = saved.initial_max_stream_data_uni;
            remote.initial_max_streams_bidi = saved.initial_max_streams_bidi;
            remote.initial_max_streams_uni = saved.initial_max_streams_uni;
        }
        return;
    }
}

namespace {

// RFC 8410 SubjectPublicKeyInfo with a 32-byte Ed25519 key.
constexpr uint8_t prefix[] = {0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0};
Auth& state(ptls_t* tls) {
    return auth_for(static_cast<picoquic_cnx_t*>(*ptls_get_data_ptr(tls)));
}

constexpr uint32_t lifetime = 600;

int save_ticket(ptls_save_ticket_t*, ptls_t* tls, ptls_iovec_t input, const ptls_save_ticket_properties_t* props) {
    auto& auth = state(tls);
    if (!auth.tickets->max_received) return 0;
    auto alpn = ptls_get_negotiated_protocol(tls);
    if (!auth.authenticated(tls) || !alpn || !props || !props->lifetime || !input.len || input.len > 65535)
        return 0;
    auto c = static_cast<picoquic_cnx_t*>(*ptls_get_data_ptr(tls));
    auto ticket = std::make_unique<Ticket>();
    ticket->peer = auth.peer;
    ticket->alpn.assign(alpn, ptls_get_negotiated_protocol_length(tls));
    ticket->expires = picoquic_current_time() + 1000000ULL * std::min(lifetime, props->lifetime);
    ticket->early = props->early_data && props->max_early_data_size == UINT32_MAX;
    ticket->limits = c->remote_parameters;
    ticket->data.assign(input.base, input.base + input.len);
    auth.tickets->received.push_back(std::move(ticket));
    auth.tickets->prune();
    return 0;
}

// Only an opaque random handle crosses the wire. The TLS session and its
// authenticated client ID stay together in memory and can be used once.
int session_ticket(ptls_encrypt_ticket_t*, ptls_t* tls, int issue, ptls_buffer_t* dst, ptls_iovec_t src) {
    auto& auth = state(tls);
    auto alpn = ptls_get_negotiated_protocol(tls);
    if (!alpn || auth.failure) return PTLS_ERROR_SESSION_NOT_FOUND;
    auth.tickets->prune();
    auto& list = auth.tickets->issued;
    if (issue) {
        if (!auth.authenticated(tls) || !src.len || src.len > 65535) return PTLS_ALERT_INTERNAL_ERROR;
        auto ticket = std::make_unique<Ticket>();
        ticket->peer = auth.peer;
        ticket->alpn.assign(alpn, ptls_get_negotiated_protocol_length(tls));
        ticket->expires = picoquic_current_time() + 1000000ULL * lifetime;
        ticket->data.assign(src.base, src.base + src.len);
        auto& handle = ticket->handle;
        if (ptls_buffer_reserve(dst, handle.size())) return PTLS_ERROR_NO_MEMORY;
        ptls_minicrypto_random_bytes(handle.data(), handle.size());
        memcpy(dst->base + dst->off, handle.data(), handle.size());
        dst->off += handle.size();
        list.push_back(std::move(ticket));
        if (list.size() > Tickets::max_issued) list.pop_front();
        return 0;
    }
    for (auto it = list.begin(); it != list.end(); ++it) {
        auto& ticket = **it;
        if (ticket.handle.size() != src.len || sodium_memcmp(ticket.handle.data(), src.base, src.len)) continue;
        if (ticket.alpn != std::string_view(alpn, ptls_get_negotiated_protocol_length(tls)) ||
            (auth.expected && !(ticket.peer == *auth.expected))) break;
        if (ptls_buffer_reserve(dst, ticket.data.size())) return PTLS_ERROR_NO_MEMORY;
        memcpy(dst->base + dst->off, ticket.data.data(), ticket.data.size());
        dst->off += ticket.data.size();
        auth.peer = ticket.peer;
        auth.resumed_peer = ticket.peer;
        list.erase(it);
        return 0;
    }
    return PTLS_ERROR_SESSION_NOT_FOUND;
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
    config->use_exporter = 1;
    config->require_client_authentication = 1;
    config->require_dhe_on_psk = 1;
    config->authenticated_tickets = 1;
    config->ticket_lifetime = lifetime;
    config->max_early_data_size = 0;
    config->encrypt_ticket->cb = session_ticket;
    config->save_ticket = static_cast<ptls_save_ticket_t*>(malloc(sizeof(ptls_save_ticket_t)));
    if (!config->save_ticket) throw Error("TLS ticket allocation failed");
    config->save_ticket->cb = save_ticket;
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
    configure_ciphers(quic, supported_ciphers());
}

// picotls selects an implementation based on this CPU. Run its process-wide
// detection only once, even when several applications open endpoints at once.
std::vector<CipherSuite> supported_ciphers() {
    static const bool accelerated = ptls_fusion_is_supported_by_cpu() != 0;
    if (accelerated) return {CipherSuite::aes128_gcm_sha256, CipherSuite::aes256_gcm_sha384,
                             CipherSuite::chacha20_poly1305_sha256};
    return {CipherSuite::chacha20_poly1305_sha256};
}

void configure_ciphers(picoquic_quic_t* quic, const std::vector<CipherSuite>& order) {
    auto available = supported_ciphers();
    if (order.empty() || order.size() > available.size()) throw Error("invalid TLS cipher list");
    for (auto id : order) {
        auto it = std::find(available.begin(), available.end(), id);
        if (it == available.end()) throw Error("unsupported or duplicate TLS cipher");
        available.erase(it);
    }
    static auto aes128 = [] {
        auto suite = ptls_minicrypto_aes128gcmsha256;
        suite.aead = &ptls_fusion_aes128gcm;
        return suite;
    }();
    static auto aes256 = [] {
        auto suite = ptls_minicrypto_aes256gcmsha384;
        suite.aead = &ptls_fusion_aes256gcm;
        return suite;
    }();
    auto suites = static_cast<ptls_cipher_suite_t**>(calloc(order.size() + 1, sizeof(ptls_cipher_suite_t*)));
    if (!suites) throw Error("TLS cipher allocation failed");
    for (size_t i = 0; i < order.size(); ++i) {
        switch (order[i]) {
        case CipherSuite::aes128_gcm_sha256: suites[i] = &aes128; break;
        case CipherSuite::aes256_gcm_sha384: suites[i] = &aes256; break;
        case CipherSuite::chacha20_poly1305_sha256: suites[i] = &ptls_minicrypto_chacha20poly1305sha256; break;
        }
    }
    auto config = static_cast<ptls_context_t*>(quic->tls_master_ctx);
    free(config->cipher_suites);
    config->cipher_suites = suites;
}

}
