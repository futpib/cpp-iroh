#pragma once
#include "iroh.hpp"
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_picotls.h>
#include <picotls/minicrypto.h>

namespace iroh::detail {

struct Identity {
    explicit Identity(std::optional<Seed>& seed);
    ~Identity();
    Identity(const Identity&) = delete;

    EndpointId id;
    uint8_t secret[64]{};
};

struct Tls {
    Tls() = default;
    ~Tls();
    Tls(const Tls&) = delete;

    void init(ngtcp2_conn* conn, Identity& local, bool server, std::string_view protocol,
              std::optional<EndpointId> pin);
    bool authenticated() const;

    ngtcp2_conn* quic = nullptr;
    ngtcp2_crypto_conn_ref ref{};
    ngtcp2_crypto_picotls_ctx ctx{};
    ptls_context_t config{};
    ptls_raw_extension_t extensions[3]{};
    ptls_iovec_t cert{}, protocol{};
    uint8_t spki[44]{};
    Identity* identity = nullptr;
    std::string alpn;
    EndpointId peer;
    std::optional<EndpointId> expected;
    bool verified = false;
    bool signed_local = false;
    const char* failure = nullptr;
};

}
