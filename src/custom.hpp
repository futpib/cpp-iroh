#pragma once
#include "net.hpp"
#include <condition_variable>
#include <deque>
#include <mutex>

namespace iroh::detail {

struct CustomPort {
    struct Queue {
        std::deque<CustomPacket> packets;
        size_t size = 0;
        bool push(const CustomAddr& peer, std::string_view data);
        CustomPacket pop();
    };

    const CustomAddr local;
    const uint32_t timeout;
    int notify;
    std::mutex mutex;
    std::condition_variable changed;
    Queue incoming, outgoing;
    CustomTransportStats counters;

    CustomPort(CustomAddr address, uint32_t timeout, int notify);
    bool send(const CustomAddr& remote, std::string_view packet);
    std::optional<CustomPacket> receive();
    std::optional<CustomPacket> take(bool wait);
    void close();
};

}
