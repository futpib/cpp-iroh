#pragma once
#include "net.hpp"
#include <map>
#include <picoquic.h>

namespace iroh::detail {

// Noq's NAT traversal extension runs entirely on authenticated QUIC packets.
// Only clients initiate paths. Servers advertise candidates and answer probes.
struct Traversal {
    static constexpr uint8_t limit = 32;
    void init(picoquic_cnx_t* c, Bindings& sockets);
    int receive(uint64_t kind, const uint8_t* data, size_t size);
    void probe(uint64_t path, const uint8_t* data, size_t size, const sockaddr* from, UdpPort* port);
    uint64_t drive(const std::vector<Address>& local, uint64_t now, bool relay_online);
    bool has_direct() const;
    void received_data();
    void mapping_changed(UdpPort& port, uint64_t now);
    void network_change();
    uint64_t prefer_direct(uint64_t now, bool relay_online);
    PathPolicy policy = PathPolicy::prefer_direct;
    std::optional<uint64_t> preferred;
    std::optional<uint64_t> fastest;
    int open(const Address& peer, UdpPort* source = nullptr);

    struct Candidate {
        Address address;
        uint64_t seq = 0;
        std::vector<uint64_t> challenges;
        uint64_t next = 0;
        UdpPort* answered = nullptr;
        bool opened = false;
    };

    bool valid(const Address& address) const;
    void send_address(uint64_t type, uint64_t number, const Address& address);
    void send_probe(uint64_t path, const Address& target, uint8_t kind, uint64_t nonce, UdpPort* source = nullptr);
    void update_local(const std::vector<Address>& local);
    picoquic_cnx_t* conn_ = nullptr;
    Bindings* sockets_ = nullptr;
    uint64_t next_seq_ = 0;
    uint64_t round_ = 0;
    uint64_t next_round_ = 0;
    uint64_t check_after_ = 0;
    uint64_t last_recovery_wake_ = 0;
    uint64_t budget_time_ = 0;
    unsigned sent_ = 0;
    bool changed_ = false;
    std::vector<Candidate> local_;
    std::vector<Candidate> candidates_;
};

}
