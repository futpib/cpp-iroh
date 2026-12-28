#pragma once
#include "iroh.hpp"
#include <picotls.h>
#include <picotls/minicrypto.h>
#include <picoquic.h>

namespace iroh::detail {

struct Identity {
    explicit Identity(std::optional<Seed>& seed);
    ~Identity();
    Identity(const Identity&) = delete;

    EndpointId id;
    uint8_t secret[64]{};
};

struct Auth {
    Identity* identity = nullptr;
    EndpointId peer;
    std::optional<EndpointId> expected;
    bool verified = false;
    bool signed_local = false;
    const char* failure = nullptr;
};

Auth& auth_for(picoquic_cnx_t* conn);
void configure_tls(picoquic_quic_t* quic, Identity& identity);
ptls_t* tls_handle(picoquic_cnx_t* conn);

}
