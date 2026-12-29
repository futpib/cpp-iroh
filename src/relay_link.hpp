#pragma once
#include "qad.hpp"

namespace iroh::detail {

// Each WebSocket is independent of the endpoint driver. A stalled write
// or a reconnect must never prevent unrelated UDP sessions from running.
class RelayLink {
public:
    RelayLink(Identity& identity, RelayConfig config, int notify, uint32_t timeout);
    ~RelayLink();
    std::string wait_registration();
    const std::string& url() const;
    const RelayConfig& config() const;
    bool online() const;
    RelayStatus status() const;
    void probe();
    std::shared_ptr<Qad> discovery() const;
    bool send(const EndpointId& peer, const uint8_t* bytes, size_t len);
    bool receive(EndpointId& peer, uint8_t* bytes, size_t& len);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}
