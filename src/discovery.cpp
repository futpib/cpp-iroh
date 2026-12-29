#include "discovery.hpp"
#include "net.hpp"

#include <arpa/inet.h>
#include <crypto_sign_ed25519.h>
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <ctime>
#include <mutex>
#include <poll.h>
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
    if (text.contains('_')) {
        try { addr.custom.push_back(CustomAddr::parse(text)); }
        catch (const Error&) {}
        return;
    }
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

bool valid_user_data(std::string_view text) {
    if (text.size() > 245) return false;
    for (size_t pos = 0; pos < text.size();) {
        uint8_t first = text[pos++];
        if (first < 0x80) continue;
        if (first < 0xc2 || first > 0xf4) return false;
        size_t count = first < 0xe0 ? 1 : first < 0xf0 ? 2 : 3;
        if (count > text.size() - pos) return false;
        uint8_t next = text[pos];
        if ((first == 0xe0 && next < 0xa0) || (first == 0xed && next >= 0xa0) ||
            (first == 0xf0 && next < 0x90) || (first == 0xf4 && next >= 0x90)) return false;
        while (count--) if ((text[pos++] & 0xc0) != 0x80) return false;
    }
    return true;
}

EndpointInfo parse_dns(EndpointId id, std::string_view dns, const std::string& suffix = {}) {
    Reader r{dns};
    r.take(4);
    auto questions = r.number(2);
    auto answers = r.number(2);
    r.take(4);
    for (size_t i = 0; i < questions; ++i) {
        r.name();
        r.take(4);
    }
    EndpointInfo info{{id, {}, {}}};
    auto& addr = info.address;
    auto expected = "_iroh." + id.z32() + suffix;
    for (size_t i = 0; i < answers; ++i) {
        auto name = r.name();
        auto type = r.number(2);
        auto cls = r.number(2);
        r.take(4);
        Reader value{r.take(r.number(2))};
        for (char& c : name) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        if (name != expected || type != 16 || cls != 1) continue;
        std::string line;
        while (value.pos < value.data.size()) {
            auto part = value.take(value.number(1));
            line.append(part.data(), part.size());
        }
        if (line.starts_with("relay=https://") && !line.contains('\0')) {
            addr.relays.push_back(line.substr(6));
        } else if (line.starts_with("user-data=") && !info.user_data) {
            // iroh-dns 1.7 reads only the field between the first and second '='.
            auto value = line.substr(10, line.find('=', 10) - 10);
            if (valid_user_data(value)) info.user_data = std::move(value);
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
    return info;
}

std::string encode_dns(const EndpointAddr& addr, const std::optional<std::string>& data, uint32_t ttl) {
    auto records = addr.relays.size() + addr.addresses.size() + addr.custom.size() + data.has_value();
    std::string packet = be(0, 2) + be(0x8000, 2) + be(0, 2) + be(records, 2) + be(0, 4);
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
    for (const auto& a : addr.custom) record("addr=" + a.text());
    if (data) record("user-data=" + *data);
    return packet;
}

} // namespace

EndpointAddr DnsLookup::resolve(EndpointId id) const {
    return resolve_info(id).address;
}

EndpointInfo DnsLookup::resolve_info(EndpointId id) const {
    using namespace std::chrono;
    if (!timeout_ms || !server.port) throw Error("invalid DNS service");
    std::string domain = origin;
    if (domain.ends_with('.')) domain.pop_back();
    if (domain.empty() || domain.size() > 194) throw Error("invalid DNS origin");
    for (char& c : domain) {
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        if (!(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' && c != '.')
            throw Error("invalid DNS origin");
    }
    auto name = "_iroh." + id.z32() + "." + domain;
    std::string question;
    for (size_t pos = 0;;) {
        size_t end = name.find('.', pos);
        auto len = (end == std::string::npos ? name.size() : end) - pos;
        if (!len || len > 63) throw Error("invalid DNS label");
        question += char(len);
        question.append(name, pos, len);
        if (end == std::string::npos) break;
        pos = end + 1;
    }
    question += be(0, 1) + be(16, 2) + be(1, 2);
    uint16_t tx;
    ptls_minicrypto_random_bytes(&tx, sizeof(tx));
    // EDNS permits an entire Iroh address record to fit in one UDP response.
    auto query = be(tx, 2) + be(0x0100, 2) + be(1, 2) + be(0, 4) + be(1, 2) + question
               + be(0, 1) + be(41, 2) + be(1232, 2) + be(0, 6);
    detail::NetAddr to(server);
    detail::Fd fd;
    fd.value = socket(to.storage.ss_family, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd.value < 0 || ::connect(fd.value, to.ptr(), to.len)) detail::io_error("DNS socket");
    auto until = steady_clock::now() + milliseconds(timeout_ms);
    auto retry = steady_clock::now();
    pollfd f{fd.value, POLLIN, 0};
    for (;;) {
        auto now = steady_clock::now();
        if (now >= until) throw Timeout("DNS lookup timed out");
        if (now >= retry) {
            if (send(fd.value, query.data(), query.size(), 0) < 0) detail::io_error("DNS send");
            retry = now + seconds(1);
        }
        int ms = int(duration_cast<milliseconds>(std::min(until, retry) - now).count()) + 1;
        int ready = poll(&f, 1, ms);
        if (!ready || (ready < 0 && errno == EINTR)) continue;
        if (ready < 0) detail::io_error("DNS poll");
        char data[4096];
        auto n = recv(fd.value, data, sizeof(data), 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (n < 0) detail::io_error("DNS receive");
        std::string_view packet(data, size_t(n));
        if (n < 12 || packet.substr(0, 2) != std::string_view(query).substr(0, 2) ||
            packet.substr(4, 2) != be(1, 2) || packet.substr(12, question.size()) != question) continue;
        if ((data[2] & 0xfa) != 0x80 || (data[3] & 15)) throw Error("DNS reply failed or truncated");
        return parse_dns(id, packet, "." + domain);
    }
}

EndpointAddr Pkarr::resolve(EndpointId id) const {
    return resolve_info(id).address;
}

EndpointInfo Pkarr::resolve_info(EndpointId id) const {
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

void detail::validate_user_data(std::string_view value) {
    if (!valid_user_data(value)) throw Error("user data must be valid UTF-8 of up to 245 bytes");
}

void detail::publish(const Pkarr& service, const Identity& identity, const EndpointInfo& info, uint32_t ttl) {
    auto& addr = info.address;
    if (!(addr.id == identity.id)) throw Error("cannot publish a different endpoint ID");
    if (info.user_data) validate_user_data(*info.user_data);
    // Reuse ticket validation and canonical address ordering.
    auto dns = encode_dns(EndpointAddr::parse(addr.ticket()), info.user_data, ttl);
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
    std::optional<EndpointInfo> latest;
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

void Publisher::update(EndpointInfo info) {
    auto& p = *impl_;
    auto& addr = info.address;
    if (p.config.publish == PublishMode::relay_only) {
        addr.addresses.clear();
        addr.custom.clear();
    } else if (p.config.publish == PublishMode::ip_only) {
        addr.relays.clear();
        addr.custom.clear();
    }
    std::lock_guard guard(p.mutex);
    if (!p.latest && addr.addresses.empty() && addr.relays.empty() && addr.custom.empty() && !info.user_data) return;
    if (p.latest && *p.latest == info) return;
    p.latest = std::move(info);
    p.dirty = true;
    p.changed.notify_one();
}

PublishStatus Publisher::status() const {
    std::lock_guard guard(impl_->mutex);
    return impl_->status;
}

}
}
