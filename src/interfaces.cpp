#include "net.hpp"
#include <algorithm>
#include <poll.h>

namespace iroh::detail {
namespace {

// Linux rtnetlink ABI. FTLC has no getifaddrs implementation. RTM_GETADDR
// returns only addresses in the network namespace of this socket.
struct Header {
    uint32_t size;
    uint16_t type, flags;
    uint32_t sequence, pid;
};

struct Interface {
    uint8_t family, prefix, flags, scope;
    uint32_t index;
};

struct Attribute {
    uint16_t size, type;
};

struct Request {
    Header header;
    Interface interface;
};

static_assert(sizeof(Request) == 24 && sizeof(Attribute) == 4);
constexpr uint16_t new_address = 20, get_address = 22;
constexpr uint16_t request_dump = 0x301, dump_interrupted = 0x10;
constexpr uint16_t error = 2, done = 3, address = 1, local = 2;

size_t align4(size_t n) { return (n + 3) & ~size_t(3); }

void collect(LocalAddresses& result, const Bindings& sockets, const uint8_t* data, size_t size) {
    if (size < sizeof(Interface)) return;
    Interface info;
    memcpy(&info, data, sizeof(info));
    if (info.family != AF_INET && info.family != AF_INET6) return;
    // Ignore link-local, tentative, deprecated and duplicate addresses.
    if (info.scope == 253 || (info.flags & (0x08 | 0x20 | 0x40))) return;
    const uint8_t* bytes = nullptr;
    size_t length = info.family == AF_INET ? 4 : 16;
    for (size_t pos = sizeof(info); pos + sizeof(Attribute) <= size;) {
        Attribute attr;
        memcpy(&attr, data + pos, sizeof(attr));
        if (attr.size < sizeof(attr) || attr.size > size - pos) return;
        if ((attr.type == local || attr.type == address) && attr.size == sizeof(attr) + length) {
            bytes = data + pos + sizeof(attr);
            if (attr.type == local) break;
        }
        pos += align4(attr.size);
    }
    if (!bytes) return;
    char ip[INET6_ADDRSTRLEN]{};
    if (!inet_ntop(info.family, bytes, ip, sizeof(ip))) return;
    std::string host(ip);
    if (host == "0.0.0.0" || host == "::") return;
    bool loopback = info.family == AF_INET ? bytes[0] == 127 : host == "::1";
    if (info.family == AF_INET && (bytes[0] >= 224 || (bytes[0] == 169 && bytes[1] == 254))) return;
    if (info.family == AF_INET6 && (bytes[0] == 255 || (bytes[0] == 254 && (bytes[1] & 0xc0) == 0x80))) return;
    auto& list = loopback ? result.loopback : result.regular;
    for (auto& port : sockets.ports) {
        if (!port->wildcard() || port->local.storage.ss_family != info.family) continue;
        Address candidate{host, port->bound.port};
        if (!synthetic(NetAddr(candidate).ptr()) && std::find(list.begin(), list.end(), candidate) == list.end())
            list.push_back(std::move(candidate));
    }
}

}

std::optional<LocalAddresses> local_addresses(const Bindings& sockets) {
    LocalAddresses result;
    if (std::none_of(sockets.ports.begin(), sockets.ports.end(), [](auto& p) { return p->wildcard(); }))
        return result;
    Fd fd;
    fd.value = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd.value < 0) return std::nullopt;
    NetworkMonitor::Address kernel{AF_NETLINK, 0, 0, 0};
    Request request{{sizeof(Request), get_address, request_dump, 1, 0}, {}};
    if (sendto(fd.value, &request, sizeof(request), 0, reinterpret_cast<sockaddr*>(&kernel), sizeof(kernel))
        != sizeof(request)) return std::nullopt;
    for (int batch = 0; batch < 64; ++batch) {
        uint8_t buffer[32768];
        NetworkMonitor::Address sender{};
        socklen_t len = sizeof(sender);
        pollfd input{fd.value, POLLIN, 0};
        if (poll(&input, 1, 10) <= 0) break;
        auto n = recvfrom(fd.value, buffer, sizeof(buffer), MSG_TRUNC, reinterpret_cast<sockaddr*>(&sender), &len);
        if (n <= 0 || size_t(n) > sizeof(buffer) || len != sizeof(sender) || sender.pid != 0) break;
        for (size_t pos = 0; pos + sizeof(Header) <= size_t(n);) {
            Header h;
            memcpy(&h, buffer + pos, sizeof(h));
            if (h.size < sizeof(h) || h.size > size_t(n) - pos || h.sequence != 1 ||
                h.type == error || (h.flags & dump_interrupted)) return std::nullopt;
            if (h.type == done) return result;
            if (h.type == new_address) collect(result, sockets, buffer + pos + sizeof(h), h.size - sizeof(h));
            pos += align4(h.size);
        }
    }
    return std::nullopt;
}

}
