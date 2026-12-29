#pragma once
#include "net.hpp"
#include "relay.hpp"

namespace iroh::detail {

picoquic_quic_t* create_quic(picoquic_stream_data_cb_fn callback, void* arg);

// The relay's X.509-authenticated address discovery service shares the
// endpoint UDP socket, but uses its own client-only QUIC and TLS context.
class Qad {
public:
    Qad(const RelayConfig& config, const Relay& relay);
    ~Qad();
    int family() const;
    void refresh();
    bool receive(NetAddr& from, NetAddr& local, uint8_t* packet, size_t size);
    uint64_t drive(uint64_t now, int fd, NetAddr& local);
    std::optional<Address> observed() const;
    std::optional<uint64_t> rtt_us() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}
