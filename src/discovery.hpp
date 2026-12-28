#pragma once
#include "tls.hpp"

namespace iroh::detail {
std::string request_pkarr(const Pkarr& service, const EndpointId& id, std::string_view body);
void publish(const Pkarr& service, const Identity& identity, const EndpointAddr& addr, uint32_t ttl);
}
