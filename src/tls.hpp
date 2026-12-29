#pragma once
#include "iroh.hpp"
#include <deque>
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

struct Ticket {
    Ticket() = default;
    Ticket(const Ticket&) = delete;
    ~Ticket();
    Seed handle{};
    EndpointId peer;
    std::string alpn;
    uint64_t expires = 0;
    std::vector<uint8_t> data;
    bool early = false;
    picoquic_tp_t limits{};
};

struct Tickets {
    static constexpr size_t max_issued = 256;
    size_t max_received = 256;
    std::deque<std::unique_ptr<Ticket>> issued, received;
    void clear();
    void prune();
};

struct Auth {
    Tickets* tickets = nullptr;
    std::optional<EndpointId> resumed_peer;
    std::unique_ptr<Ticket> offered;
    Identity* identity = nullptr;
    EndpointId peer;
    std::optional<EndpointId> expected;
    bool verified = false;
    bool signed_local = false;
    const char* failure = nullptr;
    bool authenticated(ptls_t* tls) const;
    void resume(picoquic_cnx_t* conn, const std::string& alpn, bool early);
};

Auth& auth_for(picoquic_cnx_t* conn);
void configure_tls(picoquic_quic_t* quic, Identity& identity);
std::vector<CipherSuite> supported_ciphers();
void configure_ciphers(picoquic_quic_t* quic, const std::vector<CipherSuite>& order);
ptls_t* tls_handle(picoquic_cnx_t* conn);

}
