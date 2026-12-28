#pragma once
#include "tls.hpp"

namespace iroh::detail {

// One authenticated WebSocket to an explicitly configured home relay.
class Relay {
public:
    Relay(Identity& identity, const RelayConfig& config, uint32_t timeout);
    ~Relay();
    int fd() const;
    const std::string& url() const;
    const std::string& host() const;
    void send(const EndpointId& dst, const uint8_t* data, size_t size);
    void ping();
    bool awaiting_pong() const;
    // A zero length reports that the relay lost its connection to src.
    bool receive(EndpointId& src, uint8_t* data, size_t& len, uint64_t until);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

std::string relay_url(const std::string& url);
uint64_t now();

}
