#include "monitor.hpp"
#include <algorithm>
#include <chrono>

namespace iroh::detail {

Subscription::Subscription(size_t capacity, uint32_t timeout, uint64_t filter)
    : capacity(capacity), timeout(timeout), filter(filter) {
    if (!capacity || capacity > 4096) throw Error("event queue capacity must be between 1 and 4096");
}

void Subscription::send(const Event& event) {
    if (filter && event.connection_id != filter) return;
    std::lock_guard guard(mutex);
    if (done) return;
    if (events.size() == capacity) {
        events.pop_front();
        ++dropped;
    }
    events.push_back(event);
    if (filter && event.kind == EventKind::closed) done = true;
    changed.notify_all();
}

void Subscription::close() {
    std::lock_guard guard(mutex);
    done = true;
    changed.notify_all();
}

std::optional<Event> Subscription::pop(bool wait) {
    std::unique_lock lock(mutex);
    if (wait && !changed.wait_for(lock, std::chrono::milliseconds(timeout),
                                  [this] { return !events.empty() || done; }))
        throw Timeout("waiting for Iroh event timed out");
    if (events.empty()) {
        if (done) throw Closed("event stream closed");
        return std::nullopt;
    }
    Event result = std::move(events.front());
    events.pop_front();
    return result;
}

Observers::~Observers() { close(); }

bool Observers::active() {
    std::erase_if(readers, [](auto& r) { return r.expired(); });
    if (!readers.empty()) return true;
    address.reset();
    relays.clear();
    paths.clear();
    return false;
}

void Observers::close() {
    for (auto& r : readers)
        if (auto queue = r.lock()) queue->close();
    readers.clear();
}

void Observers::send(const Event& event) {
    if (event.kind == EventKind::closed) paths.erase(event.connection_id);
    for (auto& r : readers)
        if (auto queue = r.lock()) queue->send(event);
}

void Observers::update(EndpointAddr addr, std::vector<RelayStatus> status) {
    if (addr != address) {
        address = std::move(addr);
        Event event{EventKind::address_changed};
        event.address = address;
        send(event);
    }
    if (relays == status) return;
    Event event{EventKind::relay_status};
    for (auto& previous : relays) {
        if (std::none_of(status.begin(), status.end(), [&](auto& s) { return s.url == previous.url; })) {
            previous.online = false;
            event.relay = previous;
            send(event);
        }
    }
    for (auto& relay : status) {
        if (std::find(relays.begin(), relays.end(), relay) == relays.end()) {
            event.relay = relay;
            send(event);
        }
    }
    relays = std::move(status);
}

void Observers::update(Event event, std::vector<Path> current) {
    auto& last = paths[event.connection_id];
    auto find = [](auto& routes, uint64_t id) {
        return std::find_if(routes.begin(), routes.end(), [id](auto& p) { return p.id == id; });
    };
    for (auto& p : last) {
        if (find(current, p.id) == current.end()) {
            event.kind = EventKind::path_closed;
            event.path = p;
            send(event);
        }
    }
    for (auto& p : current) {
        auto it = find(last, p.id);
        if (it == last.end()) event.kind = EventKind::path_opened;
        else if (it->selected != p.selected || it->remote != p.remote ||
                 it->relay != p.relay || it->local != p.local ||
                 it->custom != p.custom || it->local_custom != p.local_custom)
            event.kind = EventKind::path_changed;
        else continue;
        event.path = p;
        send(event);
    }
    last = std::move(current);
}

}

namespace iroh {

EventStream::EventStream(std::shared_ptr<detail::Subscription> queue) : queue_(std::move(queue)) {}

Event EventStream::next() { return std::move(*queue_->pop(true)); }

std::optional<Event> EventStream::try_next() { return queue_->pop(false); }

uint64_t EventStream::dropped() const {
    std::lock_guard guard(queue_->mutex);
    return queue_->dropped;
}

}
