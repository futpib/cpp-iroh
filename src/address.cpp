#include "iroh.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <crypto_core_ed25519.h>
#include <cstring>

namespace iroh {
namespace {

constexpr std::string_view alphabet = "abcdefghijklmnopqrstuvwxyz234567";
constexpr std::string_view hex_digits = "0123456789abcdef";
constexpr size_t max_ticket = 65536;

std::string base32(std::string_view data, std::string_view symbols = alphabet) {
    std::string out;
    unsigned buffer = 0, bits = 0;
    for (uint8_t c : data) {
        buffer = (buffer << 8) | c;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out += symbols[(buffer >> bits) & 31];
        }
    }
    if (bits) out += symbols[(buffer << (5 - bits)) & 31];
    return out;
}

std::string decode(std::string_view text) {
    std::string out;
    unsigned buffer = 0, bits = 0;
    for (char c : text) {
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        auto value = alphabet.find(c);
        if (value == std::string_view::npos) throw Error("invalid base32");
        buffer = (buffer << 5) | unsigned(value);
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out += char(buffer >> bits);
        }
    }
    if (bits >= 5 || (buffer & ((1u << bits) - 1))) throw Error("invalid base32 tail");
    return out;
}

void validate(const EndpointId& id) {
    if (crypto_core_ed25519_is_valid_point(id.bytes.data()) != 1)
        throw Error("invalid Ed25519 endpoint ID");
}

// Postcard uses unsigned LEB128 for enum indices, lengths and ports.
void number(std::string& dst, size_t n) {
    while (n >= 128) {
        dst += char(128 | (n & 127));
        n >>= 7;
    }
    dst += char(n);
}

struct Reader {
    std::string_view rest;

    std::string_view take(size_t n) {
        if (n > rest.size()) throw Error("truncated ticket");
        auto part = rest.substr(0, n);
        rest.remove_prefix(n);
        return part;
    }

    unsigned number() {
        unsigned n = 0;
        for (int shift = 0; shift <= 14; shift += 7) {
            uint8_t byte = take(1)[0];
            n |= unsigned(byte & 127) << shift;
            if (n > 65535 || (shift && !byte)) break;
            if (!(byte & 128)) return n;
        }
        throw Error("invalid ticket integer");
    }
};

void check_url(std::string_view url) {
    if (url.empty() || url.size() > 65535 || url.contains('\0') ||
        !(url.starts_with("https://") || url.starts_with("http://")))
        throw Error("invalid relay URL");
}

struct Ip {
    int family;
    std::array<uint8_t, 16> bytes{};
    uint16_t port;
    bool operator==(const Ip&) const = default;
    bool operator<(const Ip& b) const {
        if (family != b.family) return family == AF_INET;
        if (bytes != b.bytes) return bytes < b.bytes;
        return port < b.port;
    }
};

template<class T>
void canonicalize(std::vector<T>& values) {
    std::sort(values.begin(), values.end());
    values.erase(std::unique(values.begin(), values.end()), values.end());
}

} // namespace

std::string EndpointId::z32() const {
    return base32(std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()),
                  "ybndrfg8ejkmcpqxot1uwisza345h769");
}

std::string EndpointId::hex() const {
    std::string text;
    for (uint8_t byte : bytes) {
        text += hex_digits[byte >> 4];
        text += hex_digits[byte & 15];
    }
    return text;
}

EndpointId EndpointId::parse(std::string_view text) {
    EndpointId id;
    if (text.size() == 64) {
        for (auto& byte : id.bytes) {
            auto hi = hex_digits.find(text[0]);
            auto lo = hex_digits.find(text[1]);
            if (hi > 15 || lo > 15) throw Error("invalid endpoint ID");
            byte = uint8_t(hi * 16 + lo);
            text.remove_prefix(2);
        }
    } else if (text.size() == 52) {
        auto decoded = decode(text);
        memcpy(id.bytes.data(), decoded.data(), id.bytes.size());
    } else {
        throw Error("invalid endpoint ID length");
    }
    validate(id);
    return id;
}

std::string EndpointAddr::ticket() const {
    validate(id);
    if (addresses.size() + relays.size() > 65535) throw Error("too many addresses");
    auto urls = relays;
    canonicalize(urls);
    std::vector<Ip> ips;
    for (const auto& address : addresses) {
        Ip ip{address.ip.contains(':') ? AF_INET6 : AF_INET, {}, address.port};
        if (address.ip.contains('\0') || inet_pton(ip.family, address.ip.c_str(), ip.bytes.data()) != 1)
            throw Error("invalid ticket address");
        ips.push_back(ip);
    }
    canonicalize(ips);
    std::string raw(1, '\0');
    raw.append(reinterpret_cast<const char*>(id.bytes.data()), 32);
    number(raw, urls.size() + ips.size());
    for (const auto& url : urls) {
        check_url(url);
        number(raw, 0);
        number(raw, url.size());
        raw += url;
        if (raw.size() > max_ticket) throw Error("ticket too large");
    }
    for (const auto& ip : ips) {
        number(raw, 1);
        number(raw, ip.family == AF_INET ? 0 : 1);
        raw.append(reinterpret_cast<const char*>(ip.bytes.data()), ip.family == AF_INET ? 4 : 16);
        number(raw, ip.port);
    }
    if (raw.size() > max_ticket) throw Error("ticket too large");
    return "endpoint" + base32(raw);
}

EndpointAddr EndpointAddr::parse(std::string_view ticket) {
    if (!ticket.starts_with("endpoint") || ticket.size() > 8 + (max_ticket * 8 + 4) / 5)
        throw Error("invalid endpoint ticket");
    auto raw = decode(ticket.substr(8));
    Reader r{raw};
    if (r.number() != 0) throw Error("unsupported ticket version");
    EndpointAddr addr;
    memcpy(addr.id.bytes.data(), r.take(32).data(), 32);
    validate(addr.id);
    auto count = r.number();
    for (unsigned i = 0; i < count; ++i) {
        auto kind = r.number();
        if (kind == 0) {
            auto url = r.take(r.number());
            check_url(url);
            addr.relays.emplace_back(url);
        } else if (kind == 1) {
            unsigned family = r.number();
            if (family > 1) throw Error("invalid IP address type");
            auto bytes = r.take(family ? 16 : 4);
            char ip[INET6_ADDRSTRLEN];
            if (!inet_ntop(family ? AF_INET6 : AF_INET, bytes.data(), ip, sizeof(ip)))
                throw Error("invalid IP address");
            addr.addresses.push_back({ip, uint16_t(r.number())});
        } else {
            throw Error("unsupported ticket transport");
        }
    }
    if (!r.rest.empty()) throw Error("trailing data in ticket");
    return addr;
}

}
