#include "relay_link.hpp"
#include <algorithm>
#include <condition_variable>
#include <deque>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <thread>

namespace iroh::detail {
namespace {

struct Packet {
    EndpointId peer;
    std::string bytes;
};

struct Queue {
    std::deque<Packet> packets;
    size_t size = 0;

    bool push(const EndpointId& peer, const uint8_t* bytes, size_t len) {
        if (packets.size() >= 2048 || size + len > 2097152) return false;
        packets.push_back({peer, std::string(reinterpret_cast<const char*>(bytes), len)});
        size += len;
        return true;
    }

    Packet pop() {
        auto packet = std::move(packets.front());
        packets.pop_front();
        size -= packet.bytes.size();
        return packet;
    }
};

void signal_fd(int fd) {
    char b = 0;
    while (::write(fd, &b, 1) < 0 && errno == EINTR) {}
}

}

struct RelayLink::Impl {
    Identity& identity;
    RelayConfig config;
    int notify;
    uint32_t timeout;
    Fd wake_read, wake_write;
    std::mutex mutex;
    std::condition_variable registration;
    bool attempted = false;
    bool active = false;
    uint64_t registrations = 0;
    std::optional<uint64_t> latency;
    bool stopping = false;
    bool probe = false;
    std::string error;
    Queue incoming, outgoing;
    std::shared_ptr<Qad> qad;
    std::thread worker;

    Impl(Identity& id, RelayConfig cfg, int fd, uint32_t ms)
        : identity(id), config(std::move(cfg)), notify(fd), timeout(ms) {
        if (config.http_proxy) {
            if (!config.http_proxy->port) throw Error("invalid proxy port");
            NetAddr target(*config.http_proxy);
            if (config.quic_port) throw Error("QAD cannot use an HTTP proxy");
        }
        int pipe[2];
        if (pipe2(pipe, O_CLOEXEC | O_NONBLOCK)) io_error("relay pipe");
        wake_read.value = pipe[0];
        wake_write.value = pipe[1];
        worker = std::thread([this] { run(); });
    }

    ~Impl() {
        {
            std::lock_guard guard(mutex);
            stopping = true;
            registration.notify_all();
            signal_fd(wake_write.value);
        }
        worker.join();
    }

    void drive(Relay& relay) {
        constexpr uint64_t ms = 1000000;
        uint64_t next_ping = 0;
        uint64_t ping_at = 0;
        uint64_t expires = 0;
        for (;;) {
            char tokens[256];
            while (::read(wake_read.value, tokens, sizeof(tokens)) > 0) {}
            {
                std::lock_guard guard(mutex);
                if (probe) next_ping = 0;
                probe = false;
            }
            bool pending = false;
            for (unsigned i = 0; i < 64; ++i) {
                Packet packet;
                {
                    std::lock_guard guard(mutex);
                    if (outgoing.packets.empty()) {
                        if (stopping) return;
                        break;
                    }
                    packet = outgoing.pop();
                }
                relay.send(packet.peer, reinterpret_cast<const uint8_t*>(packet.bytes.data()), packet.bytes.size());
                if (i == 63) pending = true;
            }
            uint8_t bytes[65536];
            for (unsigned i = 0; i < 64; ++i) {
                size_t len = 0;
                EndpointId peer;
                if (!relay.receive(peer, bytes, len, 0)) break;
                {
                    std::lock_guard guard(mutex);
                    incoming.push(peer, bytes, len);
                }
                signal_fd(notify);
                if (i == 63) pending = true;
            }
            auto t = now();
            if (relay.awaiting_pong()) {
                if (t >= expires) throw Timeout("relay ping timed out");
            } else if (ping_at) {
                std::lock_guard guard(mutex);
                latency = (t - ping_at + 999) / 1000;
                ping_at = 0;
                signal_fd(notify);
            }
            if (!relay.awaiting_pong() && t >= next_ping) {
                relay.ping();
                ping_at = t;
                next_ping = t + 15000 * ms;
                expires = t + 5000 * ms;
            }
            if (pending) continue;
            auto deadline = relay.awaiting_pong() ? expires : next_ping;
            int timeout_ms = int((deadline - t + ms - 1) / ms);
            pollfd fds[] = {{wake_read.value, POLLIN, 0}, {relay.fd(), POLLIN, 0}};
            if (poll(fds, 2, timeout_ms) < 0 && errno != EINTR) io_error("relay poll");
        }
    }

    void status(bool connected, std::string message, std::shared_ptr<Qad> q) {
        std::lock_guard guard(mutex);
        active = connected;
        latency.reset();
        if (connected) ++registrations;
        error = std::move(message);
        qad = std::move(q);
        if (!connected) outgoing = {};
        attempted = true;
        registration.notify_all();
        signal_fd(notify);
    }

    void run() {
        int backoff = 250;
        for (;;) {
            try {
                Relay relay(identity, config, timeout);
                status(true, {}, config.quic_port ? std::make_shared<Qad>(config, relay) : nullptr);
                backoff = 250;
                drive(relay);
                return;
            } catch (const std::exception& e) {
                status(false, e.what(), nullptr);
            }
            std::unique_lock lock(mutex);
            if (registration.wait_for(lock, std::chrono::milliseconds(backoff), [this] { return stopping; })) return;
            backoff = std::min(backoff * 2, 10000);
        }
    }
};

RelayLink::RelayLink(Identity& id, RelayConfig config, int notify, uint32_t timeout)
    : impl_(std::make_unique<Impl>(id, std::move(config), notify, timeout)) {}
RelayLink::~RelayLink() = default;
const std::string& RelayLink::url() const { return impl_->config.url; }
const RelayConfig& RelayLink::config() const { return impl_->config; }

std::string RelayLink::wait_registration() {
    std::unique_lock lock(impl_->mutex);
    while (!impl_->attempted) impl_->registration.wait(lock);
    return impl_->error;
}

bool RelayLink::online() const {
    std::lock_guard guard(impl_->mutex);
    return impl_->active;
}

RelayStatus RelayLink::status() const {
    std::lock_guard guard(impl_->mutex);
    RelayStatus report{impl_->config.url, impl_->active, impl_->registrations, impl_->error};
    report.relay_rtt_us = impl_->latency;
    if (auto& qad = impl_->qad) {
        report.observed = qad->observed();
        report.udp_rtt_us = qad->rtt_us();
    }
    return report;
}

void RelayLink::probe() {
    std::lock_guard guard(impl_->mutex);
    impl_->probe = true;
    signal_fd(impl_->wake_write.value);
}

std::shared_ptr<Qad> RelayLink::discovery() const {
    std::lock_guard guard(impl_->mutex);
    return impl_->qad;
}

bool RelayLink::send(const EndpointId& peer, const uint8_t* bytes, size_t len) {
    std::lock_guard guard(impl_->mutex);
    if (!impl_->active || !impl_->outgoing.push(peer, bytes, len)) return false;
    signal_fd(impl_->wake_write.value);
    return true;
}

bool RelayLink::receive(EndpointId& peer, uint8_t* bytes, size_t& len) {
    std::lock_guard guard(impl_->mutex);
    if (impl_->incoming.packets.empty()) return false;
    auto packet = impl_->incoming.pop();
    peer = packet.peer;
    len = packet.bytes.size();
    memcpy(bytes, packet.bytes.data(), len);
    return true;
}

}
