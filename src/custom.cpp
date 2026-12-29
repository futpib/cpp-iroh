#include "custom.hpp"
#include <chrono>

namespace iroh::detail {

CustomPort::CustomPort(CustomAddr address, uint32_t timeout, int notify)
    : local(std::move(address)), timeout(timeout), notify(notify) {}

bool CustomPort::Queue::push(const CustomAddr& peer, std::string_view data) {
    auto bytes = peer.data.size() + data.size();
    if (packets.size() >= 2048 || size + bytes > 2097152) return false;
    packets.push_back({peer, std::string(data)});
    size += bytes;
    return true;
}

CustomPacket CustomPort::Queue::pop() {
    auto packet = std::move(packets.front());
    packets.pop_front();
    size -= packet.peer.data.size() + packet.data.size();
    return packet;
}

bool CustomPort::send(const CustomAddr& remote, std::string_view packet) {
    std::lock_guard guard(mutex);
    if (notify < 0 || !outgoing.push(remote, packet)) {
        ++counters.outgoing_dropped;
        return false;
    }
    changed.notify_one();
    return true;
}

std::optional<CustomPacket> CustomPort::receive() {
    std::lock_guard guard(mutex);
    if (incoming.packets.empty()) return std::nullopt;
    return incoming.pop();
}

std::optional<CustomPacket> CustomPort::take(bool wait) {
    std::unique_lock lock(mutex);
    if (wait && !changed.wait_for(lock, std::chrono::milliseconds(timeout),
                                  [this] { return notify < 0 || !outgoing.packets.empty(); }))
        throw Timeout("waiting for custom transport packet timed out");
    if (!outgoing.packets.empty()) return outgoing.pop();
    if (notify < 0) throw Closed("custom transport closed");
    return std::nullopt;
}

void CustomPort::close() {
    std::lock_guard guard(mutex);
    notify = -1;
    incoming = {};
    changed.notify_all();
}

}

namespace iroh {

CustomTransport::CustomTransport(std::shared_ptr<detail::CustomPort> port) : port_(std::move(port)) {}

CustomAddr CustomTransport::local_addr() const { return port_->local; }

CustomPacket CustomTransport::take_packet() { return std::move(*port_->take(true)); }

std::optional<CustomPacket> CustomTransport::try_take_packet() { return port_->take(false); }

bool CustomTransport::deliver(const CustomAddr& source, std::string_view packet) {
    if (source.id != port_->local.id || source == port_->local || source.data.size() > 65535)
        throw Error("invalid custom transport source");
    if (packet.empty() || packet.size() > 65535) throw Error("invalid custom packet size");
    std::lock_guard guard(port_->mutex);
    if (port_->notify < 0) throw Closed("custom transport closed");
    if (!port_->incoming.push(source, packet)) {
        ++port_->counters.incoming_dropped;
        return false;
    }
    char byte = 0;
    while (::write(port_->notify, &byte, 1) < 0 && errno == EINTR) {}
    return true;
}

CustomTransportStats CustomTransport::stats() const {
    std::lock_guard guard(port_->mutex);
    return port_->counters;
}

}
