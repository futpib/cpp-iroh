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

inline bool relay_address(const sockaddr* a) {
    if (!a || a->sa_family != AF_INET6) return false;
    static const uint8_t prefix[16] = {0xfd, 0x69, 0x72, 0x6f, 0x68};
    return !memcmp(&reinterpret_cast<const sockaddr_in6*>(a)->sin6_addr, prefix, 16);
}

inline bool custom_address(const sockaddr* a) {
    if (!a || a->sa_family != AF_INET6) return false;
    static const uint8_t prefix[16] = {0xfd, 0x69, 0x72, 0x6f, 0x68, 1};
    return !memcmp(&reinterpret_cast<const sockaddr_in6*>(a)->sin6_addr, prefix, 16);
}

inline bool synthetic(const sockaddr* a) {
    return relay_address(a) || custom_address(a);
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

// Subscribe only to kernel changes. FTLC's Linux headers omit sockaddr_nl
// and the RTMGRP_* constants, so use the fixed Linux netlink ABI here.
struct NetworkMonitor {
    struct Address {
        uint16_t family, pad;
        uint32_t pid, groups;
    };
    static constexpr uint32_t link = 1, v4_addr = 0x10, v4_route = 0x40,
                              v6_addr = 0x100, v6_route = 0x400;
    Fd fd;

    NetworkMonitor() {
        fd.value = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        Address addr{AF_NETLINK, 0, 0, link | v4_addr | v4_route | v6_addr | v6_route};
        if (fd.value >= 0 && bind(fd.value, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)))
            fd.reset();
    }

    bool changed() {
        bool update = false;
        for (int i = 0; fd.value >= 0 && i < 64; ++i) {
            Address from{};
            socklen_t len = sizeof(from);
            char byte;
            auto n = recvfrom(fd.value, &byte, 1, MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&from), &len);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == ENOBUFS) return true;
                if (errno != EAGAIN) fd.reset();
                break;
            }
            if (len == sizeof(from) && !from.pid) update = true;
        }
        return update;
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
    // Linux UDP_SEGMENT and UDP_GRO are missing from FTLC's headers.
    static constexpr int udp_segment = 103, udp_gro = 104;
    Fd fd;
    NetAddr local;
    Address bound;
    bool gso = true;

    explicit UdpPort(const Address& address) : local(address) {
        if (synthetic(local.ptr())) throw Error("reserved endpoint address");
        int family = local.storage.ss_family;
        fd.value = socket(family, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd.value < 0) io_error("socket");
        int buffer = 2 * 1024 * 1024;
        setsockopt(fd.value, SOL_SOCKET, SO_RCVBUF, &buffer, sizeof(buffer));
        setsockopt(fd.value, SOL_SOCKET, SO_SNDBUF, &buffer, sizeof(buffer));
        batching(true);
        if (family == AF_INET6) {
            int v6_only = 1;
            if (setsockopt(fd.value, IPPROTO_IPV6, IPV6_V6ONLY, &v6_only, sizeof(v6_only))) io_error("IPV6_V6ONLY");
        }
        if (bind(fd.value, local.ptr(), local.len) || getsockname(fd.value, local.ptr(), &local.len))
            io_error("bind");
        bound = NetAddr::decode(local.ptr());
    }

    bool wildcard() const { return bound.ip == "0.0.0.0" || bound.ip == "::"; }

    void batching(bool enabled) {
        gso = enabled;
        int value = enabled;
        setsockopt(fd.value, IPPROTO_UDP, udp_gro, &value, sizeof(value));
    }

    ssize_t receive(NetAddr& from, uint8_t* buf, size_t capacity, size_t& segment) {
        iovec bytes{buf, capacity};
        alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
        msghdr msg{};
        msg.msg_name = from.ptr();
        msg.msg_namelen = from.len;
        msg.msg_iov = &bytes;
        msg.msg_iovlen = 1;
        msg.msg_control = control;
        msg.msg_controllen = sizeof(control);
        auto n = recvmsg(fd.value, &msg, 0);
        if (n <= 0) return n;
        if (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) return 0;
        from.len = msg.msg_namelen;
        segment = size_t(n);
        for (auto c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
            if (c->cmsg_level != IPPROTO_UDP || c->cmsg_type != udp_gro ||
                c->cmsg_len < CMSG_LEN(sizeof(uint16_t))) continue;
            uint16_t stride;
            memcpy(&stride, CMSG_DATA(c), sizeof(stride));
            if (stride) segment = stride;
        }
        return n;
    }

    int send(NetAddr& to, uint8_t* data, size_t n, size_t segment, EndpointMetrics& metrics) {
        auto len = to.storage.ss_family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
        if (gso && segment < n) {
            iovec bytes{data, n};
            alignas(cmsghdr) char control[CMSG_SPACE(sizeof(uint16_t))]{};
            msghdr msg{};
            msg.msg_name = to.ptr();
            msg.msg_namelen = len;
            msg.msg_iov = &bytes;
            msg.msg_iovlen = 1;
            msg.msg_control = control;
            msg.msg_controllen = sizeof(control);
            auto c = CMSG_FIRSTHDR(&msg);
            c->cmsg_level = IPPROTO_UDP;
            c->cmsg_type = udp_segment;
            c->cmsg_len = CMSG_LEN(sizeof(uint16_t));
            auto stride = uint16_t(segment);
            memcpy(CMSG_DATA(c), &stride, sizeof(stride));
            ssize_t sent;
            do { sent = sendmsg(fd.value, &msg, MSG_DONTWAIT); } while (sent < 0 && errno == EINTR);
            if (sent >= 0) {
                metrics.udp_bytes_sent += size_t(sent);
                ++metrics.udp_batches_sent;
                return 0;
            }
            if (errno == EAGAIN) return errno;
            if (errno == EINVAL || errno == ENOPROTOOPT || errno == EOPNOTSUPP || errno == EIO) gso = false;
        }
        for (size_t off = 0; off < n; off += segment) {
            auto count = n - off < segment ? n - off : segment;
            ssize_t sent;
            do {
                sent = sendto(fd.value, data + off, count, MSG_DONTWAIT, to.ptr(), len);
            } while (sent < 0 && errno == EINTR);
            if (sent < 0) return errno;
            metrics.udp_bytes_sent += size_t(sent);
        }
        return 0;
    }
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

struct LocalAddresses {
    std::vector<Address> regular, loopback;
};

std::optional<LocalAddresses> local_addresses(const Bindings& sockets);

}
