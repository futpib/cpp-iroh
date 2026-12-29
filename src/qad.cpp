#include "qad.hpp"
#include <algorithm>
#include <mbedtls/md.h>
#include <mbedtls/oid.h>
#include <mbedtls/x509_crt.h>
#include <picoquic_internal.h>

namespace iroh::detail {
namespace {

constexpr char protocol[] = "/iroh-qad/0";
constexpr uint64_t second = 1000000;

struct Chain {
    mbedtls_x509_crt crt{};
    Chain() { mbedtls_x509_crt_init(&crt); }
    ~Chain() { mbedtls_x509_crt_free(&crt); }
    Chain(const Chain&) = delete;
};

int verify_signature(void* ptr, uint16_t algo, ptls_iovec_t data, ptls_iovec_t signature) {
    std::unique_ptr<Chain> chain(static_cast<Chain*>(ptr));
    if (!data.base && !signature.base) return 0;
    auto key = &chain->crt.pk;
    bool rsa = algo == PTLS_SIGNATURE_RSA_PSS_RSAE_SHA256 || algo == PTLS_SIGNATURE_RSA_PSS_RSAE_SHA384;
    bool ec = algo == PTLS_SIGNATURE_ECDSA_SECP256R1_SHA256 || algo == PTLS_SIGNATURE_ECDSA_SECP384R1_SHA384;
    if (!rsa && !ec) return PTLS_ALERT_ILLEGAL_PARAMETER;
    bool sha384 = algo == PTLS_SIGNATURE_RSA_PSS_RSAE_SHA384 || algo == PTLS_SIGNATURE_ECDSA_SECP384R1_SHA384;
    auto md = sha384 ? MBEDTLS_MD_SHA384 : MBEDTLS_MD_SHA256;
    if (ec && mbedtls_pk_get_bitlen(key) != (sha384 ? 384u : 256u)) return PTLS_ALERT_BAD_CERTIFICATE;
    auto info = mbedtls_md_info_from_type(md);
    uint8_t hash[MBEDTLS_MD_MAX_SIZE];
    if (!info || mbedtls_md(info, data.base, data.len, hash)) return PTLS_ALERT_INTERNAL_ERROR;
    auto n = mbedtls_md_get_size(info);
    mbedtls_pk_rsassa_pss_options options{md, int(n)};
    if (mbedtls_pk_verify_ext(rsa ? MBEDTLS_PK_RSASSA_PSS : MBEDTLS_PK_ECDSA, rsa ? &options : nullptr,
                              key, md, hash, n, signature.base, signature.len))
        return PTLS_ALERT_DECRYPT_ERROR;
    return 0;
}

}

struct Qad::Impl {
    Chain roots;
    NetAddr server;
    std::string host;
    std::optional<Address> result;
    std::optional<Address> report;
    uint64_t expires = 0;
    uint64_t retry = 0;
    uint64_t started = 0;
    uint64_t latency = 0;
    bool ready = false;
    picoquic_cnx_t* conn = nullptr;
    std::unique_ptr<picoquic_quic_t, decltype(&picoquic_free)> engine;

    Impl(const RelayConfig& config, const Relay& relay)
        : host(relay.host()), engine(create_quic(event, this), picoquic_free) {
        NetAddr remote;
        if (getpeername(relay.fd(), remote.ptr(), &remote.len)) io_error("relay peer");
        server = NetAddr({NetAddr::decode(remote.ptr()).ip, config.quic_port});
        if (mbedtls_x509_crt_parse_file(&roots.crt, config.ca_bundle.c_str()) < 0)
            throw Error("cannot load address discovery roots");
        static const uint16_t schemes[] = {PTLS_SIGNATURE_ECDSA_SECP256R1_SHA256,
            PTLS_SIGNATURE_ECDSA_SECP384R1_SHA384, PTLS_SIGNATURE_RSA_PSS_RSAE_SHA256,
            PTLS_SIGNATURE_RSA_PSS_RSAE_SHA384, UINT16_MAX};
        static ptls_verify_certificate_t verifier{certificate, schemes};
        auto q = engine.get();
        picoquic_set_verify_certificate_callback(q, &verifier, nullptr);
        picoquic_set_client_cert_verification_policy(q, 1);
        picoquic_enforce_client_only(q, 1);
        picoquic_set_default_address_discovery_mode(q, 2);
        picoquic_set_default_pmtud_policy(q, picoquic_pmtud_blocked);
        if (picoquic_set_cipher_suite(q, PICOQUIC_CHACHA20_POLY1305_SHA256))
            throw Error("address discovery cipher unavailable");
    }

    static int certificate(ptls_verify_certificate_t*, ptls_t* tls, const char*, decltype(&verify_signature)* verify,
                           void** ptr, ptls_iovec_t* certs, size_t count) {
        if (!count || count > 16) return PTLS_ALERT_BAD_CERTIFICATE;
        auto c = static_cast<picoquic_cnx_t*>(*ptls_get_data_ptr(tls));
        auto& self = *static_cast<Impl*>(picoquic_get_callback_context(c));
        auto chain = std::make_unique<Chain>();
        auto leaf = &chain->crt;
        for (size_t i = 0; i < count; ++i)
            if (mbedtls_x509_crt_parse_der(leaf, certs[i].base, certs[i].len))
                return PTLS_ALERT_BAD_CERTIFICATE;
        uint32_t flags = 0;
        if (mbedtls_x509_crt_verify(leaf, &self.roots.crt, nullptr, self.host.c_str(), &flags, nullptr, nullptr) ||
            mbedtls_x509_crt_check_key_usage(leaf, MBEDTLS_X509_KU_DIGITAL_SIGNATURE) ||
            mbedtls_x509_crt_check_extended_key_usage(leaf, MBEDTLS_OID_SERVER_AUTH,
                                                      MBEDTLS_OID_SIZE(MBEDTLS_OID_SERVER_AUTH)))
            return PTLS_ALERT_BAD_CERTIFICATE;
        *verify = verify_signature;
        *ptr = chain.release();
        return 0;
    }

    static int event(picoquic_cnx_t* c, uint64_t id, uint8_t*, size_t, picoquic_call_back_event_t kind,
                     void* ptr, void*) {
        auto& self = *static_cast<Impl*>(ptr);
        if (kind == picoquic_callback_ready) {
            auto tls = tls_handle(c);
            auto alpn = ptls_get_negotiated_protocol(tls);
            if (!ptls_handshake_is_complete(tls) || !alpn ||
                std::string_view(alpn, ptls_get_negotiated_protocol_length(tls)) != protocol) return -1;
            self.ready = true;
        } else if (kind == picoquic_callback_path_address_observed) {
            NetAddr addr;
            if (picoquic_get_path_addr(c, id, 3, &addr.storage) || synthetic(addr.ptr()) ||
                addr.storage.ss_family != self.server.storage.ss_family) return 0;
            auto a = NetAddr::decode(addr.ptr());
            if (a.port && a.ip != "::" && a.ip != "0.0.0.0") self.report = std::move(a);
        }
        return 0;
    }

    void start(uint64_t now, NetAddr& local) {
        started = now;
        retry = now + 5 * second;
        ready = false;
        report.reset();
        conn = picoquic_create_cnx(engine.get(), picoquic_null_connection_id, picoquic_null_connection_id,
                                   server.ptr(), now, 1, host.c_str(), protocol, 1);
        if (conn) {
            picoquic_set_local_addr(conn, local.ptr());
            if (picoquic_start_client_cnx(conn)) {
                picoquic_delete_cnx(conn);
                conn = nullptr;
            }
        }
    }

    uint64_t drive(uint64_t now, int fd, NetAddr& local) {
        if (local.storage.ss_family != server.storage.ss_family) return UINT64_MAX;
        if (expires <= now) result.reset();
        if (conn && (picoquic_get_cnx_state(conn) == picoquic_state_disconnected || now >= started + 5 * second)) {
            picoquic_delete_cnx(conn);
            conn = nullptr;
        }
        if (!conn && now >= retry) start(now, local);
        if (!conn) return retry;
        if (ready && report) {
            result = report;
            latency = conn->path[0]->smoothed_rtt;
            report.reset();
            expires = now + 60 * second;
            retry = now + 20 * second;
            picoquic_close(conn, 0);
        }
        for (unsigned i = 0; i < 8; ++i) {
            uint8_t packet[PICOQUIC_MAX_PACKET_SIZE];
            NetAddr to, from;
            int index = 0;
            size_t n = 0;
            if (picoquic_prepare_next_packet(engine.get(), now, packet, sizeof(packet), &n, &to.storage,
                                              &from.storage, &index, nullptr, nullptr) || !n) break;
            if (!picoquic_compare_addr(to.ptr(), server.ptr()))
                sendto(fd, packet, n, MSG_DONTWAIT, server.ptr(), server.len);
        }
        return std::min(started + 5 * second,
                        now + uint64_t(picoquic_get_next_wake_delay(engine.get(), now, second)));
    }
};

Qad::Qad(const RelayConfig& config, const Relay& relay) : impl_(std::make_unique<Impl>(config, relay)) {}
Qad::~Qad() = default;
void Qad::refresh() {
    if (impl_->conn) {
        picoquic_delete_cnx(impl_->conn);
        impl_->conn = nullptr;
    }
    impl_->retry = 0;
}

int Qad::family() const { return impl_->server.storage.ss_family; }
std::optional<Address> Qad::observed() const { return impl_->result; }
std::optional<uint64_t> Qad::rtt_us() const {
    if (!impl_->result || !impl_->latency) return std::nullopt;
    return impl_->latency;
}
uint64_t Qad::drive(uint64_t now, int fd, NetAddr& local) { return impl_->drive(now, fd, local); }

bool Qad::receive(NetAddr& from, NetAddr& local, uint8_t* packet, size_t size) {
    if (picoquic_compare_addr(from.ptr(), impl_->server.ptr())) return false;
    if (impl_->conn) picoquic_incoming_packet(impl_->engine.get(), packet, size, from.ptr(), local.ptr(), 0, 0,
                                             picoquic_current_time());
    return true;
}

}
