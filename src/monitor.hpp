#pragma once
#include <iroh.hpp>
#include <condition_variable>
#include <deque>
#include <map>
#include <mutex>

namespace iroh::detail {

// Readers never own a socket or session. The QUIC driver wakes each reader
// through its own queue, without having to call back into application code.
struct Subscription {
    const size_t capacity;
    const uint32_t timeout;
    const uint64_t filter;
    std::mutex mutex;
    std::condition_variable changed;
    std::deque<Event> events;
    uint64_t dropped = 0;
    bool done = false;

    Subscription(size_t capacity, uint32_t timeout, uint64_t filter);
    void send(const Event& event);
    void close();
    std::optional<Event> pop(bool wait);
};

struct Observers {
    std::vector<std::weak_ptr<Subscription>> readers;
    std::optional<EndpointAddr> address;
    std::vector<RelayStatus> relays;
    std::map<uint64_t, std::vector<Path>> paths;

    ~Observers();
    bool active();
    void send(const Event& event);
    void update(EndpointAddr addr, std::vector<RelayStatus> status);
    void update(Event event, std::vector<Path> current);
    void close();
};

}
