#pragma once
#include "iroh.hpp"
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <unistd.h>

namespace iroh::detail {

[[noreturn]] inline void io_error(const char* what) {
    throw Error(std::string(what) + ": " + strerror(errno));
}

inline bool synthetic(const sockaddr* a) {
    if (!a || a->sa_family != AF_INET6) return false;
    static const uint8_t prefix[16] = {0xfd, 0x69, 0x72, 0x6f, 0x68};
    return !memcmp(&reinterpret_cast<const sockaddr_in6*>(a)->sin6_addr, prefix, 16);
}

struct Fd {
    int value = -1;
    Fd() = default;
    Fd(const Fd&) = delete;
    ~Fd() { reset(); }
    void reset() {
        if (value >= 0) ::close(value);
        value = -1;
    }
};

struct NetAddr {
    sockaddr_storage storage{};
    socklen_t len = sizeof(storage);

    NetAddr() = default;
    explicit NetAddr(const Address& a) {
        if (a.ip.contains('\0')) throw Error("invalid IP");
        if (!a.ip.contains(':')) {
            auto* v4 = reinterpret_cast<sockaddr_in*>(&storage);
            v4->sin_family = AF_INET;
            v4->sin_port = htons(a.port);
            if (inet_pton(AF_INET, a.ip.c_str(), &v4->sin_addr) != 1) throw Error("invalid IPv4");
            len = sizeof(*v4);
        } else {
            auto* v6 = reinterpret_cast<sockaddr_in6*>(&storage);
            v6->sin6_family = AF_INET6;
            v6->sin6_port = htons(a.port);
            if (inet_pton(AF_INET6, a.ip.c_str(), &v6->sin6_addr) != 1) throw Error("invalid IPv6");
            len = sizeof(*v6);
        }
    }

    sockaddr* ptr() { return reinterpret_cast<sockaddr*>(&storage); }

    bool matches(const sockaddr* a) const {
        if (storage.ss_family != a->sa_family) return false;
        if (a->sa_family == AF_INET) {
            auto local = reinterpret_cast<const sockaddr_in*>(&storage);
            auto other = reinterpret_cast<const sockaddr_in*>(a);
            return local->sin_port == other->sin_port && local->sin_addr.s_addr == other->sin_addr.s_addr;
        }
        auto local = reinterpret_cast<const sockaddr_in6*>(&storage);
        auto other = reinterpret_cast<const sockaddr_in6*>(a);
        return local->sin6_port == other->sin6_port && !memcmp(&local->sin6_addr, &other->sin6_addr, 16);
    }

    static Address decode(const sockaddr* a) {
        char ip[INET6_ADDRSTRLEN]{};
        if (a->sa_family == AF_INET) {
            auto v4 = reinterpret_cast<const sockaddr_in*>(a);
            if (inet_ntop(AF_INET, &v4->sin_addr, ip, sizeof(ip)))
                return {ip, ntohs(v4->sin_port)};
        } else if (a->sa_family == AF_INET6) {
            auto v6 = reinterpret_cast<const sockaddr_in6*>(a);
            if (inet_ntop(AF_INET6, &v6->sin6_addr, ip, sizeof(ip)))
                return {ip, ntohs(v6->sin6_port)};
        }
        throw Error("invalid socket address");
    }
};

struct UdpPort {
    Fd fd;
    NetAddr local;
    Address bound;

    explicit UdpPort(const Address& address) : local(address) {
        if (synthetic(local.ptr())) throw Error("reserved endpoint address");
        int family = local.storage.ss_family;
        fd.value = socket(family, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd.value < 0) io_error("socket");
        if (family == AF_INET6) {
            int v6_only = 1;
            if (setsockopt(fd.value, IPPROTO_IPV6, IPV6_V6ONLY, &v6_only, sizeof(v6_only))) io_error("IPV6_V6ONLY");
        }
        if (bind(fd.value, local.ptr(), local.len) || getsockname(fd.value, local.ptr(), &local.len))
            io_error("bind");
        bound = NetAddr::decode(local.ptr());
    }

    bool wildcard() const { return bound.ip == "0.0.0.0" || bound.ip == "::"; }
};

struct Bindings {
    std::vector<std::unique_ptr<UdpPort>> ports;

    UdpPort* find(int family, const sockaddr* local = nullptr) const {
        for (auto& port : ports) {
            if (port->local.storage.ss_family != family) continue;
            if (!local || !local->sa_family || port->local.matches(local)) return port.get();
        }
        return nullptr;
    }
};

}
