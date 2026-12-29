#include "discovery.hpp"

#include <arpa/inet.h>
#include <crypto_sign_ed25519.h>
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <ctime>
#include <mutex>
#include <thread>

namespace iroh {
namespace {

std::string be(uint64_t value, size_t bytes) {
    std::string out(bytes, '\0');
    while (bytes) {
        out[--bytes] = char(value);
        value >>= 8;
    }
    return out;
}

std::string signable(uint64_t seq, std::string_view packet) {
    auto message = "3:seqi" + std::to_string(seq) + "e1:v" + std::to_string(packet.size()) + ":";
    message.append(packet.data(), packet.size());
    return message;
}

// Bounded DNS wire reader for the TXT answers in an Iroh signed packet.
struct Reader {
    std::string_view data;
    size_t pos = 0;

    std::string_view take(size_t len) {
        if (len > data.size() - pos) throw Error("truncated Pkarr packet");
        auto part = data.substr(pos, len);
        pos += len;
        return part;
    }

    uint64_t number(size_t len) {
        uint64_t n = 0;
        for (uint8_t byte : take(len)) n = (n << 8) | byte;
        return n;
    }

    std::string name() {
        std::string out;
        size_t end = 0;
        for (int i = 0; i < 128; ++i) {
            auto offset = pos;
            size_t len = number(1);
            if (!len) {
                if (end) pos = end;
                return out;
            }
            if (len >= 192) {
                size_t dest = (len - 192) * 256 + number(1);
                if (dest >= offset) throw Error("invalid DNS pointer");
                if (!end) end = pos;
                pos = dest;
                continue;
            }
            if (len > 63 || out.size() + len >= 255) throw Error("invalid DNS name");
            auto label = take(len);
            if (label.contains('.')) throw Error("invalid DNS label");
            if (!out.empty()) out += '.';
            out.append(label.data(), label.size());
        }
        throw Error("too many DNS labels");
    }
};

void add_address(EndpointAddr& addr, std::string_view text) {
    auto colon = text.rfind(':');
    if (colon == std::string_view::npos || text.contains('\0')) return;
    auto host = text.substr(0, colon);
    auto port = text.substr(colon + 1);
    if (port.empty() || port.size() > 5) return;
    unsigned n = 0;
    for (char c : port) {
        if (c < '0' || c > '9') return;
        n = n * 10 + unsigned(c - '0');
    }
    if (!n || n > 65535) return;
    bool v6 = host.starts_with("[") && host.ends_with("]");
    if (v6) host = host.substr(1, host.size() - 2);
    std::string ip(host);
    uint8_t bytes[16];
    if (inet_pton(v6 ? AF_INET6 : AF_INET, ip.c_str(), bytes) == 1)
        addr.addresses.push_back({ip, uint16_t(n)});
}

EndpointAddr parse_dns(EndpointId id, std::string_view dns) {
    Reader r{dns};
    r.take(4);
    auto questions = r.number(2);
    auto answers = r.number(2);
    r.take(4);
    for (size_t i = 0; i < questions; ++i) {
        r.name();
        r.take(4);
    }
    EndpointAddr addr{id, {}, {}};
    auto expected = "_iroh." + id.z32();
    for (size_t i = 0; i < answers; ++i) {
        auto name = r.name();
        auto type = r.number(2);
        auto cls = r.number(2);
        r.take(4);
        Reader value{r.take(r.number(2))};
        if (name != expected || type != 16 || cls != 1) continue;
        std::string line;
        while (value.pos < value.data.size()) {
            auto part = value.take(value.number(1));
            line.append(part.data(), part.size());
        }
        if (line.starts_with("relay=https://") && !line.contains('\0')) {
            addr.relays.push_back(line.substr(6));
        } else if (line.starts_with("addr=")) {
            std::string_view list(line);
            list.remove_prefix(5);
            for (;;) {
                auto space = list.find(' ');
                add_address(addr, list.substr(0, space));
                if (space == std::string_view::npos) break;
                list.remove_prefix(space + 1);
            }
        }
    }
    return addr;
}

std::string encode_dns(const EndpointAddr& addr, uint32_t ttl) {
    std::string packet = be(0, 2) + be(0x8000, 2) + be(0, 2) +
                         be(addr.relays.size() + addr.addresses.size(), 2) + be(0, 4);
    auto record = [&](const std::string& value) {
        if (value.size() > 255) throw Error("Iroh TXT value too long");
        if (packet.size() == 12) {
            packet += "\x05_iroh";
            packet += char(52);
            packet += addr.id.z32();
            packet += '\0';
        } else {
            packet += be(0xc00c, 2);
        }
        packet += be(16, 2) + be(1, 2) + be(ttl, 4) + be(value.size() + 1, 2);
        packet += char(value.size());
        packet += value;
        if (packet.size() > 1000) throw Error("Iroh DNS packet too large");
    };
    for (const auto& url : addr.relays) record("relay=" + url);
    for (const auto& a : addr.addresses) {
        auto ip = a.ip.contains(':') ? "[" + a.ip + "]" : a.ip;
        record("addr=" + ip + ":" + std::to_string(a.port));
    }
    return packet;
}

} // namespace

EndpointAddr Pkarr::resolve(EndpointId id) const {
    auto payload = detail::request_pkarr(*this, id, {});
    Reader r{payload};
    auto signature = r.take(64);
    auto seq = r.number(8);
    auto dns = r.data.substr(r.pos);
    auto msg = signable(seq, dns);
    if (crypto_sign_ed25519_verify_detached(reinterpret_cast<const uint8_t*>(signature.data()),
            reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), id.bytes.data()))
        throw Error("invalid Pkarr signature");
    return parse_dns(id, dns);
}

void detail::publish(const Pkarr& service, const Identity& identity, const EndpointAddr& addr, uint32_t ttl) {
    if (!(addr.id == identity.id)) throw Error("cannot publish a different endpoint ID");
    // Reuse ticket validation and canonical address ordering.
    auto dns = encode_dns(EndpointAddr::parse(addr.ticket()), ttl);
    timespec t{};
    clock_gettime(CLOCK_REALTIME, &t);
    auto seq = uint64_t(t.tv_sec) * 1000000 + t.tv_nsec / 1000;
    auto msg = signable(seq, dns);
    std::string payload(64, '\0');
    if (crypto_sign_ed25519_detached(reinterpret_cast<uint8_t*>(payload.data()), nullptr,
            reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), identity.secret))
        throw Error("cannot sign Pkarr update");
    payload += be(seq, 8) + dns;
    request_pkarr(service, addr.id, payload);
}

namespace detail {

// Signing and HTTPS may block. The endpoint worker only replaces the latest
// address, so a slow directory never delays UDP or queues stale updates.
struct Publisher::Impl {
    const Identity& identity;
    DiscoveryConfig config;
    std::mutex mutex;
    std::condition_variable changed;
    std::optional<EndpointAddr> latest;
    PublishStatus status;
    bool dirty = false, stopping = false;
    std::thread worker;

    Impl(const Identity& id, DiscoveryConfig cfg)
        : identity(id), config(std::move(cfg)), worker([this] { run(); }) {}

    ~Impl() {
        {
            std::lock_guard guard(mutex);
            stopping = true;
            changed.notify_one();
        }
        worker.join();
    }

    void run() {
        using namespace std::chrono;
        uint32_t backoff = 250;
        std::unique_lock lock(mutex);
        while (!stopping) {
            if (!latest) {
                changed.wait(lock, [this] { return stopping || dirty; });
                continue;
            }
            auto addr = *latest;
            dirty = false;
            lock.unlock();
            std::string error;
            try {
                publish(*config.pkarr, identity, addr, config.ttl);
            } catch (const std::exception& e) {
                error = e.what();
            }
            lock.lock();
            uint32_t delay;
            status.last_error = error;
            if (error.empty()) {
                ++status.published;
                delay = config.republish_ms;
                backoff = 250;
            } else {
                ++status.failures;
                delay = backoff;
                backoff = std::min(backoff * 2, 60000u);
            }
            changed.wait_for(lock, milliseconds(delay), [this] { return stopping || dirty; });
        }
    }
};

Publisher::Publisher(const Identity& identity, DiscoveryConfig config)
    : impl_(std::make_unique<Impl>(identity, std::move(config))) {}
Publisher::~Publisher() = default;

void Publisher::update(EndpointAddr addr) {
    auto& p = *impl_;
    if (p.config.publish == PublishMode::relay_only) addr.addresses.clear();
    std::lock_guard guard(p.mutex);
    if (!p.latest && addr.addresses.empty() && addr.relays.empty()) return;
    if (p.latest && p.latest->addresses == addr.addresses && p.latest->relays == addr.relays) return;
    p.latest = std::move(addr);
    p.dirty = true;
    p.changed.notify_one();
}

PublishStatus Publisher::status() const {
    std::lock_guard guard(impl_->mutex);
    return impl_->status;
}

}
}
