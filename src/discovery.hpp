#pragma once
#include "tls.hpp"

namespace iroh::detail {
std::string request_pkarr(const Pkarr& service, const EndpointId& id, std::string_view body);
void validate_user_data(std::string_view value);
void publish(const Pkarr& service, const Identity& identity, const EndpointInfo& info, uint32_t ttl);

class Publisher {
public:
    Publisher(const Identity& identity, DiscoveryConfig config);
    ~Publisher();
    void update(EndpointInfo info);
    PublishStatus status() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
