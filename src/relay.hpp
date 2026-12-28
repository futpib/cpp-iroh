#pragma once
#include "tls.hpp"

namespace iroh::detail {

// One authenticated WebSocket to an explicitly configured home relay.
class Relay {
public:
    Relay(Identity& identity, const std::string& url, const std::string& ca, uint32_t timeout);
    ~Relay();
    int fd() const;
    const std::string& url() const;
    const std::string& host() const;
    void send(const EndpointId& dst, const uint8_t* data, size_t size);
    bool receive(EndpointId& src, uint8_t* data, size_t& len, uint64_t until);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

uint64_t now();

}
