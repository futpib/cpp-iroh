#include "relay.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <netdb.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <unistd.h>
#include <blake3.h>
#include <crypto_sign_ed25519.h>
#include <mbedtls/base64.h>
#include <mbedtls/error.h>
#include <mbedtls/sha1.h>
#include <mbedtls/ssl.h>
#include <psa/crypto.h>

namespace iroh::detail {
namespace {
constexpr uint64_t ms = NGTCP2_MILLISECONDS;
constexpr size_t frame_limit = 1024 * 1024;

void check(int code) {
    if (code >= 0) return;
    char msg[256]{};
    mbedtls_strerror(code, msg, sizeof(msg));
    throw Error(std::string("relay TLS: ") + msg);
}

std::string base64(const uint8_t* data, size_t len) {
    uint8_t buf[64];
    size_t size;
    check(mbedtls_base64_encode(buf, sizeof(buf), &size, data, len));
    return std::string(reinterpret_cast<char*>(buf), size);
}

std::string lower(std::string text) {
    for (auto& c : text)
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return text;
}

struct Url {
    std::string host, authority, path, canonical;
    std::string service = "443";

    explicit Url(const std::string& url) {
        if (!url.starts_with("https://") || url.size() > 4096)
            throw Error("expected an HTTPS relay URL");
        for (unsigned char c : url)
            if (c <= 32 || c >= 127 || c == '@' || c == '?' || c == '#' || c == '\\')
                throw Error("invalid relay URL");
        auto slash = url.find('/', 8);
        path = slash == std::string::npos ? "/" : url.substr(slash);
        if (path.back() != '/') path += '/';
        authority = lower(url.substr(8, slash - 8));
        size_t sep = authority.rfind(':');
        bool ipv6 = authority.starts_with("[");
        if (ipv6 && authority.ends_with("]")) sep = std::string::npos;
        host = authority.substr(0, sep);
        if (ipv6) {
            if (!host.ends_with("]")) throw Error("invalid IPv6 relay host");
            host = host.substr(1, host.size() - 2);
        }
        if (host.ends_with(".")) host.pop_back();
        if (host.empty() || host.ends_with(".")) throw Error("invalid relay host");
        if (sep != std::string::npos) {
            service = authority.substr(sep + 1);
            if (service.empty() || service.size() > 5 || service.front() == '0' ||
                service.find_first_not_of("0123456789") != std::string::npos ||
                std::stoi(service) > 65535) throw Error("invalid relay port");
        }
        canonical = "https://" + (ipv6 ? "[" + host + "]" : host);
        if (service != "443") canonical += ":" + service;
        canonical += path;
    }
};

bool ready(int fd, short events, uint64_t until) {
    for (;;) {
        auto t = now();
        if (t >= until) return false;
        pollfd p{fd, events, 0};
        int delay = int(std::min<uint64_t>((until - t + ms - 1) / ms, 60000));
        int rv = poll(&p, 1, delay);
        if (rv < 0 && errno != EINTR) throw Error("relay poll failed");
        if (rv > 0) return true;
    }
}

int tcp_connect(const Url& url, uint64_t until) {
    addrinfo hints{}, *result = nullptr;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(url.host.c_str(), url.service.c_str(), &hints, &result))
        throw Error("relay host lookup failed");
    std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> addresses(result, freeaddrinfo);
    for (auto p = result; p; p = p->ai_next) {
        int fd = socket(p->ai_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) continue;
        int error = 0, one = 1;
        socklen_t len = sizeof(error);
        if (!connect(fd, p->ai_addr, p->ai_addrlen) ||
            (errno == EINPROGRESS && ready(fd, POLLOUT, until) &&
             !getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && !error)) {
            setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            return fd;
        }
        close(fd);
    }
    throw Error("relay TCP connection failed");
}

int bio_write(void* fd, const unsigned char* data, size_t len) {
    auto n = send(*static_cast<int*>(fd), data, len, MSG_NOSIGNAL);
    if (n >= 0) return int(n);
    if (errno == EAGAIN || errno == EINTR) return MBEDTLS_ERR_SSL_WANT_WRITE;
    return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}

int bio_read(void* fd, unsigned char* data, size_t len) {
    auto n = recv(*static_cast<int*>(fd), data, len, 0);
    if (n >= 0) return int(n);
    if (errno == EAGAIN || errno == EINTR) return MBEDTLS_ERR_SSL_WANT_READ;
    return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}

int random_bytes(void*, unsigned char* data, size_t len) {
    ptls_minicrypto_random_bytes(data, len);
    return 0;
}

} // namespace

struct Relay::Impl {
    Url url;
    int fd = -1;
    uint64_t timeout;
    mbedtls_ssl_context tls{};
    mbedtls_ssl_config config{};
    mbedtls_x509_crt roots{};
    std::string input, partial;
    bool fragmented = false;
    std::string batch;
    size_t pos = 0, segment = 0;
    EndpointId sender;

    Impl(const std::string& u, uint32_t timeout_ms) : url(u), timeout(timeout_ms * ms) {
        mbedtls_ssl_init(&tls);
        mbedtls_ssl_config_init(&config);
        mbedtls_x509_crt_init(&roots);
    }

    Impl(const Impl&) = delete;
    Impl& operator=(const Impl&) = delete;

    ~Impl() {
        mbedtls_ssl_free(&tls);
        mbedtls_ssl_config_free(&config);
        mbedtls_x509_crt_free(&roots);
        if (fd >= 0) close(fd);
    }

    bool retry(int rv, uint64_t until) {
        if (rv == MBEDTLS_ERR_SSL_WANT_READ) return ready(fd, POLLIN, until);
        if (rv == MBEDTLS_ERR_SSL_WANT_WRITE) return ready(fd, POLLOUT, until);
        if (rv == 0) throw Closed("relay disconnected");
        check(rv);
        return true;
    }

    void connect_tls(const std::string& ca, uint64_t until) {
        if (psa_crypto_init() != PSA_SUCCESS) throw Error("TLS initialization failed");
        fd = tcp_connect(url, until);
        check(mbedtls_x509_crt_parse_file(&roots, ca.c_str()));
        check(mbedtls_ssl_config_defaults(&config, MBEDTLS_SSL_IS_CLIENT,
                                          MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT));
        mbedtls_ssl_conf_authmode(&config, MBEDTLS_SSL_VERIFY_REQUIRED);
        mbedtls_ssl_conf_ca_chain(&config, &roots, nullptr);
        mbedtls_ssl_conf_rng(&config, random_bytes, nullptr);
        check(mbedtls_ssl_setup(&tls, &config));
        check(mbedtls_ssl_set_hostname(&tls, url.host.c_str()));
        mbedtls_ssl_set_bio(&tls, &fd, bio_write, bio_read, nullptr);
        for (;;) {
            int rv = mbedtls_ssl_handshake(&tls);
            if (!rv) break;
            if (!retry(rv, until)) throw Timeout("relay handshake timed out");
        }
        if (mbedtls_ssl_get_verify_result(&tls)) throw Error("relay certificate rejected");
    }

    void write(std::string_view bytes) {
        auto until = now() + timeout;
        while (!bytes.empty()) {
            auto ptr = reinterpret_cast<const uint8_t*>(bytes.data());
            int rv = mbedtls_ssl_write(&tls, ptr, bytes.size());
            if (rv > 0) bytes.remove_prefix(size_t(rv));
            else if (!retry(rv, until)) throw Timeout("relay write timed out");
        }
    }

    bool fill(size_t size, uint64_t until) {
        while (input.size() < size) {
            if (now() >= until) return false;
            uint8_t buf[16384];
            int rv = mbedtls_ssl_read(&tls, buf, sizeof(buf));
            if (rv > 0) input.append(reinterpret_cast<char*>(buf), size_t(rv));
            else if (!retry(rv, until)) return false;
        }
        return true;
    }

    void upgrade(uint64_t until) {
        uint8_t nonce[16], digest[20];
        ptls_minicrypto_random_bytes(nonce, sizeof(nonce));
        auto key = base64(nonce, sizeof(nonce));
        auto challenge = key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        check(mbedtls_sha1(reinterpret_cast<const uint8_t*>(challenge.data()), challenge.size(), digest));
        write("GET " + url.path + "relay HTTP/1.1\r\nHost: " + url.authority +
              "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
              "Sec-WebSocket-Protocol: iroh-relay-v3\r\nSec-WebSocket-Key: " + key + "\r\n\r\n");
        while (!input.contains("\r\n\r\n")) {
            if (input.size() > 16384) throw Error("relay HTTP headers too large");
            if (!fill(input.size() + 1, until)) throw Timeout("relay upgrade timed out");
        }
        if (!input.starts_with("HTTP/1.1 101 ")) throw Error("relay WebSocket upgrade refused");
        bool accepted = false, protocol = false, upgrade = false, connection = false;
        size_t start = input.find("\r\n") + 2;
        for (;;) {
            auto end = input.find("\r\n", start);
            if (end == start) break;
            auto line = input.substr(start, end - start);
            auto colon = line.find(':');
            if (colon == std::string::npos) throw Error("invalid relay HTTP header");
            auto name = lower(line.substr(0, colon));
            auto value = line.substr(colon + 1);
            value.erase(0, value.find_first_not_of(" \t"));
            if (name == "sec-websocket-accept") accepted = value == base64(digest, 20);
            if (name == "sec-websocket-protocol") protocol = value == "iroh-relay-v3";
            if (name == "upgrade") upgrade = lower(value) == "websocket";
            if (name == "connection") connection = lower(value) == "upgrade";
            start = end + 2;
        }
        if (!accepted || !protocol || !upgrade || !connection) throw Error("invalid relay upgrade");
        input.erase(0, start + 2);
    }

    void frame(std::string_view payload, unsigned op = 2) {
        std::string bytes;
        bytes += char(0x80 | op);
        if (payload.size() < 126) {
            bytes += char(0x80 | payload.size());
        } else {
            if (payload.size() > 65535) throw Error("relay frame too large");
            bytes += char(0xfe);
            bytes += char(payload.size() >> 8);
            bytes += char(payload.size());
        }
        uint8_t mask[4];
        ptls_minicrypto_random_bytes(mask, sizeof(mask));
        bytes.append(reinterpret_cast<char*>(mask), 4);
        for (size_t i = 0; i < payload.size(); ++i) bytes += char(payload[i] ^ mask[i % 4]);
        write(bytes);
    }

    // Preserve partial messages across QUIC timer expirations.
    bool message(std::string& out, uint64_t until) {
        while (now() < until && fill(2, until)) {
            uint8_t op = input[0] & 15;
            bool fin = input[0] & 128;
            size_t len = uint8_t(input[1]), offset = 2;
            if ((input[0] & 112) || len >= 128) throw Error("invalid WebSocket flags");
            if (len >= 126) {
                offset += len == 126 ? 2 : 8;
                if (!fill(offset, until)) return false;
                len = 0;
                for (size_t i = 2; i < offset; ++i) len = (len << 8) | uint8_t(input[i]);
            }
            if (len > frame_limit - partial.size() || (op >= 8 && (!fin || len > 125)))
                throw Error("invalid WebSocket frame length");
            if (!fill(offset + len, until)) return false;
            auto payload = input.substr(offset, len);
            input.erase(0, offset + len);
            if (op == 8) throw Closed("relay WebSocket closed");
            if (op == 9) { frame(payload, 10); continue; }
            if (op == 10) continue;
            if (op != (fragmented ? 0 : 2)) throw Error("invalid WebSocket opcode");
            partial += payload;
            fragmented = !fin;
            if (fin) {
                out.swap(partial);
                partial.clear();
                return true;
            }
        }
        return false;
    }

    void authenticate(Identity& id, uint64_t until) {
        std::string challenge;
        if (!message(challenge, until)) throw Timeout("relay challenge timed out");
        if (challenge.size() != 17 || challenge[0] != 0) throw Error("invalid relay challenge");

        blake3_hasher hash;
        uint8_t digest[32], signature[64];
        blake3_hasher_init_derive_key(&hash, "iroh-relay handshake v3 challenge signature");
        blake3_hasher_update(&hash, challenge.data() + 1, 16);
        blake3_hasher_update(&hash, url.canonical.data(), url.canonical.size());
        blake3_hasher_finalize(&hash, digest, sizeof(digest));
        if (crypto_sign_ed25519_detached(signature, nullptr, digest, sizeof(digest), id.secret))
            throw Error("cannot sign relay challenge");
        std::string auth(1, 1);
        auth.append(reinterpret_cast<const char*>(id.id.bytes.data()), 32);
        auth += char(64);
        auth.append(reinterpret_cast<char*>(signature), 64);
        frame(auth);
        std::string confirmation;
        if (!message(confirmation, until)) throw Timeout("relay authentication timed out");
        if (confirmation != std::string(1, 2)) throw Error("relay authentication rejected");
    }
};

Relay::Relay(Identity& identity, const std::string& url, const std::string& ca, uint32_t timeout)
    : impl_(std::make_unique<Impl>(url, timeout)) {
    auto until = now() + impl_->timeout;
    impl_->connect_tls(ca, until);
    impl_->upgrade(until);
    impl_->authenticate(identity, until);
}

Relay::~Relay() = default;
const std::string& Relay::url() const { return impl_->url.canonical; }

void Relay::send(const EndpointId& dst, const uint8_t* data, size_t size) {
    std::string payload(1, 4);
    payload.append(reinterpret_cast<const char*>(dst.bytes.data()), 32);
    payload += char(0); // no ECN
    payload.append(reinterpret_cast<const char*>(data), size);
    impl_->frame(payload);
}

bool Relay::receive(EndpointId& src, uint8_t* data, size_t& len, uint64_t until) {
    auto& r = *impl_;
    while (r.pos == r.batch.size()) {
        std::string msg;
        if (!r.message(msg, until)) return false;
        if (msg.empty()) throw Error("empty relay message");
        unsigned tag = uint8_t(msg[0]);
        if (tag == 9 && msg.size() == 9) {
            msg[0] = 10;
            r.frame(msg);
            continue;
        }
        if (tag == 12) throw Closed("relay restarting");
        if (tag != 6 && tag != 7) continue;
        auto header = tag == 6 ? 34u : 36u;
        if (msg.size() <= header || msg.size() > 65536) throw Error("invalid relay datagram");
        memcpy(r.sender.bytes.data(), msg.data() + 1, 32);
        r.segment = tag == 6 ? msg.size() - header : (uint8_t(msg[34]) << 8) | uint8_t(msg[35]);
        if (!r.segment) throw Error("empty relay segment");
        r.batch = std::move(msg);
        r.pos = header;
    }
    src = r.sender;
    len = std::min(r.segment, r.batch.size() - r.pos);
    memcpy(data, r.batch.data() + r.pos, len);
    r.pos += len;
    return true;
}

}
