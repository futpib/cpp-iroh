#pragma once
#include "tls.hpp"

namespace iroh::detail {
std::string request_pkarr(const Pkarr& service, const EndpointId& id, std::string_view body);
void publish(const Pkarr& service, const Identity& identity, const EndpointAddr& addr, uint32_t ttl);

class Publisher {
public:
    Publisher(const Identity& identity, DiscoveryConfig config);
    ~Publisher();
    void update(EndpointAddr addr);
    PublishStatus status() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
