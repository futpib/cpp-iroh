#include "relay.hpp"
#include "discovery.hpp"
#include "net.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <map>
#include <mutex>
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
constexpr uint64_t ms = 1000000;
constexpr size_t frame_limit = 1024 * 1024;

void check(int code) {
    if (code >= 0) return;
    char msg[256]{};
    mbedtls_strerror(code, msg, sizeof(msg));
    throw Error(std::string("HTTPS TLS: ") + msg);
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
            throw Error("expected an HTTPS URL");
        for (unsigned char c : url)
            if (c <= 32 || c >= 127 || c == '@' || c == '?' || c == '#' || c == '\\')
                throw Error("invalid HTTPS URL");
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
        if (host.empty() || host.ends_with(".")) throw Error("invalid HTTPS host");
        if (sep != std::string::npos) {
            service = authority.substr(sep + 1);
            if (service.empty() || service.size() > 5 || service.front() == '0' ||
                service.find_first_not_of("0123456789") != std::string::npos ||
                std::stoi(service) > 65535) throw Error("invalid HTTPS port");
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
        if (rv < 0 && errno != EINTR) throw Error("HTTPS poll failed");
        if (rv > 0) return true;
    }
}

int tcp_connect(const std::string& host, const std::string& service, uint64_t until) {
    addrinfo hints{}, *result = nullptr;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host.c_str(), service.c_str(), &hints, &result))
        throw Error("HTTPS host lookup failed");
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
    throw Error("HTTPS TCP connection failed");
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

struct Https {
    Url url;
    int fd = -1;
    uint64_t timeout;
    mbedtls_ssl_context tls{};
    mbedtls_ssl_config config{};
    mbedtls_x509_crt roots{};
    std::string input;

    Https(const std::string& u, uint32_t timeout_ms) : url(u), timeout(timeout_ms * ms) {
        mbedtls_ssl_init(&tls);
        mbedtls_ssl_config_init(&config);
        mbedtls_x509_crt_init(&roots);
    }

    Https(const Https&) = delete;
    Https& operator=(const Https&) = delete;

    ~Https() {
        mbedtls_ssl_free(&tls);
        mbedtls_ssl_config_free(&config);
        mbedtls_x509_crt_free(&roots);
        if (fd >= 0) close(fd);
    }

    bool retry(int rv, uint64_t until) {
        if (rv == MBEDTLS_ERR_SSL_WANT_READ) return ready(fd, POLLIN, until);
        if (rv == MBEDTLS_ERR_SSL_WANT_WRITE) return ready(fd, POLLOUT, until);
        if (rv == 0) throw Closed("HTTPS disconnected");
        check(rv);
        return true;
    }

    void connect_proxy(const Address& proxy, uint64_t until) {
        if (!proxy.port) throw Error("invalid proxy port");
        NetAddr target(proxy);
        fd = tcp_connect(NetAddr::decode(target.ptr()).ip, std::to_string(proxy.port), until);
        auto authority = (url.host.contains(':') ? "[" + url.host + "]" : url.host) + ":" + url.service;
        auto request = "CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\n\r\n";
        size_t off = 0;
        while (off < request.size()) {
            if (!ready(fd, POLLOUT, until)) throw Timeout("proxy write timeout");
            auto n = send(fd, request.data() + off, request.size() - off, MSG_NOSIGNAL);
            if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
            if (n <= 0) throw Error("proxy write failed");
            off += size_t(n);
        }
        std::string response;
        while (!response.ends_with("\r\n\r\n")) {
            if (!ready(fd, POLLIN, until)) throw Timeout("proxy response timeout");
            char buf[1024];
            auto n = recv(fd, buf, sizeof(buf), 0);
            if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
            if (n <= 0) throw Error("proxy disconnected");
            response.append(buf, size_t(n));
            if (response.size() > 8192) throw Error("proxy response too large");
        }
        if (response.size() < 14 || !(response.starts_with("HTTP/1.1 2") || response.starts_with("HTTP/1.0 2")) ||
            response[10] < '0' || response[10] > '9' || response[11] < '0' || response[11] > '9' ||
            (response[12] != ' ' && response[12] != '\r'))
            throw Error("proxy refused CONNECT");
    }

    void connect_tls(const std::string& ca, const std::optional<Address>& proxy, uint64_t until) {
        // Mbed TLS 3.6 populates its shared cipher list lazily, without a lock.
        static std::once_flag initialized;
        std::call_once(initialized, [] {
            if (psa_crypto_init() != PSA_SUCCESS) throw Error("TLS initialization failed");
            mbedtls_ssl_list_ciphersuites();
        });
        // Keep the original TLS hostname and certificate verification inside the tunnel.
        if (proxy) connect_proxy(*proxy, until);
        else fd = tcp_connect(url.host, url.service, until);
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
            if (!retry(rv, until)) throw Timeout("HTTPS handshake timed out");
        }
        if (mbedtls_ssl_get_verify_result(&tls)) throw Error("HTTPS certificate rejected");
    }

    void write(std::string_view bytes) {
        auto until = now() + timeout;
        while (!bytes.empty()) {
            auto ptr = reinterpret_cast<const uint8_t*>(bytes.data());
            int rv = mbedtls_ssl_write(&tls, ptr, bytes.size());
            if (rv > 0) bytes.remove_prefix(size_t(rv));
            else if (!retry(rv, until)) throw Timeout("HTTPS write timed out");
        }
    }

    bool fill(size_t size, uint64_t until) {
        while (input.size() < size) {
            if (until && now() >= until) return false;
            uint8_t buf[16384];
            int rv = mbedtls_ssl_read(&tls, buf, sizeof(buf));
            if (rv > 0) input.append(reinterpret_cast<char*>(buf), size_t(rv));
            else if (!retry(rv, until)) return false;
        }
        return true;
    }

    std::string line(uint64_t until, size_t limit) {
        for (;;) {
            auto end = input.find("\r\n");
            if (end != std::string::npos && end <= limit) {
                auto text = input.substr(0, end);
                input.erase(0, end + 2);
                return text;
            }
            if (input.size() > limit) throw Error("HTTP line too long");
            if (!fill(input.size() + 1, until)) throw Timeout("HTTP response timed out");
        }
    }

    std::map<std::string, std::string> headers(uint64_t until, bool upgrade) {
        std::map<std::string, std::string> fields;
        auto status = line(until, 512);
        if ((!status.starts_with("HTTP/1.1 ") && !status.starts_with("HTTP/1.0 ")) ||
            status.size() < 12 || (upgrade ? status.substr(9, 3) != "101" : status[9] != '2'))
            throw Error("HTTP request refused");
        for (size_t total = 0; total < 16384;) {
            auto text = line(until, 16384);
            if (text.empty()) return fields;
            total += text.size() + 2;
            auto colon = text.find(':');
            if (colon == std::string::npos) throw Error("invalid HTTP header");
            auto name = lower(text.substr(0, colon));
            auto value = text.substr(colon + 1);
            value.erase(0, value.find_first_not_of(" \t"));
            if (fields.contains(name) && (name == "content-length" || name == "transfer-encoding" ||
                                       name.starts_with("sec-websocket-")))
                throw Error("duplicate HTTP header");
            fields[name] = value;
        }
        throw Error("HTTP headers too large");
    }
};

size_t bounded_length(std::string_view text, unsigned base) {
    size_t len = 0;
    if (text.empty()) throw Error("missing response length");
    for (char c : text) {
        auto digit = std::string_view("0123456789abcdef").find(c);
        if (digit >= base || (len = len * base + digit) > 1072)
            throw Error("invalid Pkarr response length");
    }
    return len;
}

} // namespace

std::string request_pkarr(const Pkarr& service, const EndpointId& id, std::string_view body) {
    Https http(service.url, service.timeout_ms);
    auto until = now() + http.timeout;
    http.connect_tls(service.ca_bundle, service.http_proxy, until);
    std::string request = body.empty() ? "GET " : "PUT ";
    request += http.url.path + id.z32() + " HTTP/1.1\r\nHost: " + http.url.authority +
               "\r\nConnection: close\r\n";
    if (!body.empty())
        request += "Content-Type: application/octet-stream\r\nContent-Length: " + std::to_string(body.size()) + "\r\n";
    request += "\r\n";
    if (!body.empty()) request.append(body.data(), body.size());
    http.write(request);
    auto fields = http.headers(until, false);
    if (!body.empty()) return {};
    if (!fields.contains("transfer-encoding")) {
        auto len = bounded_length(fields["content-length"], 10);
        if (!http.fill(len, until)) throw Timeout("Pkarr read timed out");
        return http.input.substr(0, len);
    }
    if (lower(fields["transfer-encoding"]) != "chunked" || fields.contains("content-length"))
        throw Error("unsupported HTTP transfer encoding");
    std::string result;
    for (;;) {
        auto len = bounded_length(lower(http.line(until, 16)), 16);
        if (!len) return result;
        if (len + result.size() > 1072) throw Error("oversize Pkarr response");
        if (!http.fill(len + 2, until)) throw Timeout("Pkarr read timed out");
        if (http.input.substr(len, 2) != "\r\n") throw Error("invalid HTTP chunk");
        result.append(http.input.data(), len);
        http.input.erase(0, len + 2);
    }
}

struct Relay::Impl : Https {
    using Https::Https;
    std::string partial;
    bool fragmented = false;
    std::string batch, pong;
    size_t pos = 0, segment = 0;
    EndpointId sender;

    void upgrade(uint64_t until, const std::string& token) {
        std::string auth;
        if (!token.empty()) {
            for (unsigned char c : token)
                if (c < 33 || c >= 127) throw Error("invalid relay authorization token");
            auth = "Authorization: Bearer " + token + "\r\n";
        }
        uint8_t nonce[16], digest[20];
        ptls_minicrypto_random_bytes(nonce, sizeof(nonce));
        auto key = base64(nonce, sizeof(nonce));
        auto challenge = key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        check(mbedtls_sha1(reinterpret_cast<const uint8_t*>(challenge.data()), challenge.size(), digest));
        write("GET " + url.path + "relay HTTP/1.1\r\nHost: " + url.authority +
              "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
              "Sec-WebSocket-Protocol: iroh-relay-v3\r\nSec-WebSocket-Key: " + key + "\r\n" + auth + "\r\n");
        auto fields = headers(until, true);
        if (fields["sec-websocket-accept"] != base64(digest, 20) ||
            fields["sec-websocket-protocol"] != "iroh-relay-v3" ||
            lower(fields["upgrade"]) != "websocket" || lower(fields["connection"]) != "upgrade")
            throw Error("invalid relay upgrade");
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
        while ((!until || now() < until) && fill(2, until)) {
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

std::string relay_url(const std::string& url) { return Url(url).canonical; }

Relay::Relay(Identity& identity, const RelayConfig& config, uint32_t timeout)
    : impl_(std::make_unique<Impl>(config.url, timeout)) {
    auto until = now() + impl_->timeout;
    impl_->connect_tls(config.ca_bundle, config.http_proxy, until);
    impl_->upgrade(until, config.auth_token);
    impl_->authenticate(identity, until);
}

Relay::~Relay() {
    // Let the relay consume the final QUIC close before the TCP socket
    // disappears. Closing with unread records can otherwise send a reset.
    try {
        impl_->timeout = 100 * ms;
        impl_->frame(std::string_view("\x03\xe8", 2), 8);
        mbedtls_ssl_close_notify(&impl_->tls);
        shutdown(impl_->fd, SHUT_WR);
        auto until = now() + 150 * ms;
        char buffer[4096];
        while (ready(impl_->fd, POLLIN, until) && recv(impl_->fd, buffer, sizeof(buffer), 0) > 0) {}
    } catch (...) {}
}
int Relay::fd() const { return impl_->fd; }
const std::string& Relay::url() const { return impl_->url.canonical; }
const std::string& Relay::host() const { return impl_->url.host; }

void Relay::send(const EndpointId& dst, const uint8_t* data, size_t size) {
    std::string payload(1, 4);
    payload.append(reinterpret_cast<const char*>(dst.bytes.data()), 32);
    payload += char(0); // no ECN
    payload.append(reinterpret_cast<const char*>(data), size);
    impl_->frame(payload);
}

void Relay::ping() {
    std::string payload(9, '\0');
    payload[0] = 9;
    ptls_minicrypto_random_bytes(payload.data() + 1, 8);
    impl_->frame(payload);
    payload[0] = 10;
    impl_->pong = std::move(payload);
}

bool Relay::awaiting_pong() const { return !impl_->pong.empty(); }

bool Relay::receive(EndpointId& src, uint8_t* data, size_t& len, uint64_t until) {
    auto& r = *impl_;
    while (r.pos == r.batch.size()) {
        std::string msg;
        if (!r.message(msg, until)) return false;
        if (msg.empty()) throw Error("empty relay message");
        unsigned tag = uint8_t(msg[0]);
        if (tag == 8 && msg.size() == 33) {
            memcpy(src.bytes.data(), msg.data() + 1, 32);
            len = 0;
            return true;
        }
        if (tag == 10 && msg == r.pong) {
            r.pong.clear();
            continue;
        }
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
