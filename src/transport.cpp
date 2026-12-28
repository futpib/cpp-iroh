#include "relay.hpp"
#include "discovery.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <deque>
#include <map>
#include <arpa/inet.h>
#include <poll.h>
#include <time.h>
#include <unistd.h>

namespace iroh::detail {

using Time = ngtcp2_tstamp;
constexpr size_t mtu = 1200;
constexpr size_t window = 256 * 1024;

Time now() {
    timespec t{};
    clock_gettime(CLOCK_MONOTONIC, &t);
    return uint64_t(t.tv_sec) * NGTCP2_SECONDS + t.tv_nsec;
}

namespace {
struct Unreachable : Error { using Error::Error; };

[[noreturn]] void io_error(const char* what) {
    throw Error(std::string(what) + ": " + strerror(errno));
}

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
    ngtcp2_addr quic() { return {ptr(), len}; }
    uint16_t port() const {
        if (storage.ss_family == AF_INET)
            return ntohs(reinterpret_cast<const sockaddr_in*>(&storage)->sin_port);
        return ntohs(reinterpret_cast<const sockaddr_in6*>(&storage)->sin6_port);
    }
};

struct Packet {
    EndpointId sender;
    NetAddr from;
    uint8_t data[65536];
    size_t size = 0;
};

void random_bytes(uint8_t* buf, size_t size, const ngtcp2_rand_ctx*) {
    ptls_minicrypto_random_bytes(buf, size);
}

int new_cid(ngtcp2_conn*, ngtcp2_cid* id, ngtcp2_stateless_reset_token* token,
            size_t len, void*) {
    id->datalen = len;
    ptls_minicrypto_random_bytes(id->data, len);
    ptls_minicrypto_random_bytes(token->data, sizeof(token->data));
    return 0;
}

ngtcp2_cid random_cid() {
    ngtcp2_cid id{};
    id.datalen = 12;
    ptls_minicrypto_random_bytes(id.data, id.datalen);
    return id;
}

struct Chunk {
    uint64_t end;
    std::string data;
};

}

struct Flow {
    std::string received;
    std::deque<Chunk> pending;
    uint64_t written = 0;
    bool fin = false;
    bool finished = false;
    bool reset = false;
    bool accepted = false;
    bool retired = false;
};

struct Socket {
    Identity identity;
    NetAddr local;
    Address address;
    int fd = -1;
    uint32_t timeout = 10000;
    std::unique_ptr<Relay> relay;
    Session* active = nullptr;

    Socket(Address addr, std::optional<Seed>& seed)
        : identity(seed), local(addr), address(std::move(addr)) {
        fd = socket(local.storage.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0) io_error("socket");
        if (bind(fd, local.ptr(), local.len) || getsockname(fd, local.ptr(), &local.len)) {
            int e = errno;
            close(fd);
            errno = e;
            io_error("bind");
        }
        address.port = local.port();
    }

    ~Socket() { close(fd); }

    Time deadline() const { return now() + timeout * NGTCP2_MILLISECONDS; }

    bool receive(Packet& packet, Time until) {
        if (relay) return relay->receive(packet.sender, packet.data, packet.size, until);
        for (;;) {
            auto t = now();
            if (t >= until) return false;
            auto ms = (until - t + NGTCP2_MILLISECONDS - 1) / NGTCP2_MILLISECONDS;
            pollfd p{fd, POLLIN, 0};
            int rv = poll(&p, 1, static_cast<int>(std::min<uint64_t>(ms, 60000)));
            if (rv == 0 || (rv < 0 && errno == EINTR)) continue;
            if (rv < 0) io_error("poll");
            packet.from = NetAddr{};
            auto n = recvfrom(fd, packet.data, sizeof(packet.data), MSG_DONTWAIT,
                              packet.from.ptr(), &packet.from.len);
            if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
            if (n < 0) io_error("recvfrom");
            if (!n) continue;
            packet.size = size_t(n);
            return true;
        }
    }
};

struct Session {
    std::shared_ptr<Socket> socket;
    Tls tls;
    ngtcp2_conn* conn = nullptr;
    EndpointId relay_peer;
    NetAddr remote;
    ngtcp2_path path{};
    std::map<int64_t, std::shared_ptr<Flow>> flows;
    std::deque<int64_t> incoming[2];
    std::deque<std::string> datagrams;
    bool closed = false;

    explicit Session(std::shared_ptr<Socket> s) : socket(std::move(s)) {
        if (socket->active) throw Error("endpoint already in use");
        socket->active = this;
    }

    ~Session() {
        close(0);
        if (conn) ngtcp2_conn_del(conn);
        if (socket->active == this) socket->active = nullptr;
    }

    Flow& receive_flow(int64_t id) {
        auto& entry = flows[id];
        if (!entry) {
            entry = std::make_shared<Flow>();
            incoming[(id & 2) != 0].push_back(id);
        }
        return *entry;
    }

    // Return stream credit only after the application accepts the stream.
    // Otherwise a peer could queue arbitrarily many empty FINs.
    void retire(int64_t id) {
        if (!ngtcp2_conn_is_local_stream2(conn, id)) {
            if (id & 2) ngtcp2_conn_extend_max_streams_uni(conn, 1);
            else ngtcp2_conn_extend_max_streams_bidi(conn, 1);
        }
        flows.erase(id);
    }

    static int received(ngtcp2_conn*, uint32_t flags, int64_t id, uint64_t,
                        const uint8_t* data, size_t len, void* user, void*) {
        auto& s = *static_cast<Session*>(user);
        auto& f = s.receive_flow(id);
        if (len) f.received.append(reinterpret_cast<const char*>(data), len);
        if (flags & NGTCP2_STREAM_DATA_FLAG_FIN) f.fin = true;
        return 0;
    }

    static int acked(ngtcp2_conn*, int64_t id, uint64_t offset, uint64_t len, void* user, void*) {
        auto& q = static_cast<Session*>(user)->flows.at(id)->pending;
        while (!q.empty() && q.front().end <= offset + len) q.pop_front();
        return 0;
    }

    static int stream_reset(ngtcp2_conn*, int64_t id, uint64_t, uint64_t, void* user, void*) {
        static_cast<Session*>(user)->receive_flow(id).reset = true;
        return 0;
    }

    static int stream_closed(ngtcp2_conn*, uint32_t flags, int64_t id, uint64_t, void* user, void*) {
        auto& s = *static_cast<Session*>(user);
        auto& f = s.receive_flow(id);
        if (flags & NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET) f.reset = true;
        f.pending.clear();
        f.retired = true;
        if (f.accepted) s.retire(id);
        return 0;
    }

    static int datagram(ngtcp2_conn*, uint32_t, const uint8_t* data, size_t len, void* user) {
        auto& q = static_cast<Session*>(user)->datagrams;
        if (q.size() == 128) q.pop_front();
        q.emplace_back(reinterpret_cast<const char*>(data), len);
        return 0;
    }

    void init(std::string_view alpn, std::optional<EndpointId> pin, Time until,
              bool server, const Address* target = nullptr) {
        if (alpn.empty() || alpn.size() > 255 || alpn.contains('\0'))
            throw Error("ALPN must contain 1 to 255 non-NUL bytes");
        if (pin && *pin == socket->identity.id) throw Error("cannot connect to self");
        Packet first;
        ngtcp2_pkt_hd hd{};
        if (server) {
            do {
                if (!socket->receive(first, until)) throw Timeout("accept timed out");
            } while (ngtcp2_accept(&hd, first.data, first.size) != 0 || hd.version != NGTCP2_PROTO_VER_V1);
            if (socket->relay) {
                if (pin && !(*pin == first.sender)) throw Error("unexpected relay sender");
                pin = first.sender;
            } else {
                remote = first.from;
            }
        } else if (target) {
            remote = NetAddr(*target);
        }
        if (socket->relay) {
            relay_peer = *pin;
            // ngtcp2 needs a stable path label even when UDP is not in use.
            remote = NetAddr({socket->local.storage.ss_family == AF_INET ? "127.0.0.1" : "::1", 443});
        }
        path.local = socket->local.quic();
        path.remote = remote.quic();

        ngtcp2_callbacks cb{};
        cb.client_initial = ngtcp2_crypto_client_initial_cb;
        cb.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
        cb.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
        cb.encrypt = ngtcp2_crypto_encrypt_cb;
        cb.decrypt = ngtcp2_crypto_decrypt_cb;
        cb.hp_mask = ngtcp2_crypto_hp_mask_cb;
        cb.recv_retry = ngtcp2_crypto_recv_retry_cb;
        cb.rand = random_bytes;
        cb.update_key = ngtcp2_crypto_update_key_cb;
        cb.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
        cb.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
        cb.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
        cb.get_new_connection_id2 = new_cid;
        cb.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
        cb.recv_stream_data = received;
        cb.acked_stream_data_offset = acked;
        cb.stream_reset = stream_reset;
        cb.stream_close = stream_closed;
        cb.recv_datagram = datagram;

        ngtcp2_settings settings;
        ngtcp2_settings_default(&settings);
        settings.initial_ts = now();
        settings.max_tx_udp_payload_size = mtu;
        settings.no_pmtud = 1;
        ngtcp2_transport_params params;
        ngtcp2_transport_params_default(&params);
        params.initial_max_streams_bidi = params.initial_max_streams_uni = 64;
        params.initial_max_stream_data_bidi_local = window;
        params.initial_max_stream_data_bidi_remote = window;
        params.initial_max_stream_data_uni = window;
        params.initial_max_data = 8 * window;
        params.max_idle_timeout = 30 * NGTCP2_SECONDS;
        params.max_datagram_frame_size = mtu;
        params.active_connection_id_limit = 4;
        auto scid = random_cid();
        int rv;
        if (server) {
            params.original_dcid = hd.dcid;
            params.original_dcid_present = 1;
            rv = ngtcp2_conn_server_new(&conn, &hd.scid, &scid, &path, hd.version,
                                        &cb, &settings, &params, nullptr, this);
        } else {
            auto dcid = random_cid();
            rv = ngtcp2_conn_client_new(&conn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1,
                                        &cb, &settings, &params, nullptr, this);
        }
        if (rv) throw Error(ngtcp2_strerror(rv));
        tls.init(conn, socket->identity, server, alpn, pin);
        if (server) ingest(first);
        flush();
        while (!ngtcp2_conn_get_handshake_completed2(conn)) pump(until);
        if (!tls.authenticated()) throw Error("incomplete Iroh authentication");
    }

    void terminate(const ngtcp2_ccerr& reason) noexcept {
        if (closed || !conn) return;
        closed = true;
        socket->active = nullptr;
        if (!tls.ctx.ptls) return;
        uint8_t buf[mtu];
        auto n = ngtcp2_conn_write_connection_close(conn, nullptr, nullptr, buf, mtu, &reason, now());
        if (n <= 0) return;
        if (socket->relay) {
            try { socket->relay->send(relay_peer, buf, size_t(n)); }
            catch (...) {} // close is best effort, including during destruction
        } else {
            sendto(socket->fd, buf, size_t(n), MSG_DONTWAIT, remote.ptr(), remote.len);
        }
    }

    void close(uint64_t code) {
        ngtcp2_ccerr reason;
        ngtcp2_ccerr_default(&reason);
        ngtcp2_ccerr_set_application_error(&reason, code, nullptr, 0);
        terminate(reason);
    }

    [[noreturn]] void fail(int rv) {
        if (rv == NGTCP2_ERR_DRAINING || rv == NGTCP2_ERR_IDLE_CLOSE) {
            closed = true;
            socket->active = nullptr;
            throw Closed(ngtcp2_strerror(rv));
        }
        ngtcp2_ccerr reason;
        ngtcp2_ccerr_default(&reason);
        if (rv == NGTCP2_ERR_CRYPTO)
            ngtcp2_ccerr_set_tls_alert(&reason, ngtcp2_conn_get_tls_alert2(conn), nullptr, 0);
        else
            ngtcp2_ccerr_set_liberr(&reason, rv, nullptr, 0);
        terminate(reason);
        if (tls.failure) throw Error(tls.failure);
        throw Error(std::string(ngtcp2_strerror(rv)) + " (TLS alert " +
                    std::to_string(ngtcp2_conn_get_tls_alert2(conn)) + ")");
    }

    void ensure_open() const {
        if (closed) throw Closed("connection closed");
    }

    void ingest(Packet& p) {
        if (socket->relay) {
            if (!(p.sender == relay_peer)) return;
        } else {
            auto candidate = path;
            candidate.remote = p.from.quic();
            if (!ngtcp2_path_eq(&candidate, &path)) return;
        }
        ngtcp2_pkt_info info{};
        int rv = ngtcp2_conn_read_pkt(conn, &path, &info, p.data, p.size, now());
        if (rv) fail(rv);
    }

    void transmit(uint8_t* buf, ngtcp2_ssize n, Time t) {
        if (n < 0) fail(int(n));
        if (socket->relay) {
            socket->relay->send(relay_peer, buf, size_t(n));
            ngtcp2_conn_update_pkt_tx_time(conn, t);
            return;
        }
        ssize_t sent;
        do {
            sent = sendto(socket->fd, buf, size_t(n), 0, remote.ptr(), remote.len);
        } while (sent < 0 && errno == EINTR);
        if (sent < 0 && (errno == EHOSTUNREACH || errno == ENETUNREACH))
            throw Unreachable("unreachable UDP address");
        if (sent != n) io_error("sendto");
        ngtcp2_conn_update_pkt_tx_time(conn, t);
    }

    void flush() {
        uint8_t buf[mtu];
        for (;;) {
            auto t = now();
            auto n = ngtcp2_conn_write_pkt(conn, nullptr, nullptr, buf, mtu, t);
            if (!n) return;
            transmit(buf, n, t);
        }
    }

    void pump(Time until) {
        ensure_open();
        if (now() >= until) throw Timeout("Iroh operation timed out");
        Packet p;
        if (socket->receive(p, std::min(until, ngtcp2_conn_get_expiry2(conn)))) {
            ingest(p);
        } else {
            int rv = ngtcp2_conn_handle_expiry(conn, now());
            if (rv) fail(rv);
        }
        flush();
    }

    int64_t open(bool uni) {
        ensure_open();
        auto until = socket->deadline();
        int64_t id;
        for (;;) {
            int rv = uni ? ngtcp2_conn_open_uni_stream(conn, &id, nullptr)
                         : ngtcp2_conn_open_bidi_stream(conn, &id, nullptr);
            if (!rv) break;
            if (rv != NGTCP2_ERR_STREAM_ID_BLOCKED) fail(rv);
            pump(until);
        }
        flows[id] = std::make_shared<Flow>();
        return id;
    }

    int64_t accept(bool uni) {
        auto until = socket->deadline();
        ensure_open();
        auto& q = incoming[uni];
        while (q.empty()) pump(until);
        auto id = q.front();
        q.pop_front();
        return id;
    }

    void write(int64_t id, Flow& f, std::string_view data, bool fin) {
        ensure_open();
        if ((id & 2) && !ngtcp2_conn_is_local_stream2(conn, id)) throw Error("receive-only stream");
        if (f.finished || f.reset || f.retired) throw Error("stream is not writable");
        auto until = socket->deadline();
        // ngtcp2 borrows each buffer until acknowledgement or stream close.
        uint8_t buf[mtu];
        while (!data.empty() || fin) {
            size_t len = std::min<size_t>(65536, data.size());
            const uint8_t* bytes = nullptr;
            if (len) {
                f.pending.push_back({f.written + len, std::string(data.substr(0, len))});
                bytes = reinterpret_cast<const uint8_t*>(f.pending.back().data.data());
            }
            size_t pos = 0;
            for (;;) {
                if (f.reset || f.retired) throw Error("stream reset");
                ngtcp2_ssize used = -1;
                auto t = now();
                auto n = ngtcp2_conn_write_stream(conn, nullptr, nullptr, buf, mtu, &used,
                    fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0, id, bytes ? bytes + pos : nullptr, len - pos, t);
                if (!n || n == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
                    try {
                        pump(until);
                    } catch (...) {
                        // A partial write cannot be safely retried from byte zero.
                        close(1);
                        throw;
                    }
                    continue;
                }
                transmit(buf, n, t);
                if (used >= 0) {
                    pos += size_t(used);
                    f.written += uint64_t(used);
                    if (pos == len) break;
                }
            }
            if (fin) { f.finished = true; break; }
            data.remove_prefix(len);
        }
    }

    void send_datagram(std::string_view data) {
        ensure_open();
        auto params = ngtcp2_conn_get_remote_transport_params2(conn);
        if (data.size() > 1150 || data.size() + 3 > params->max_datagram_frame_size)
            throw Error("datagram unsupported or too large");
        auto until = socket->deadline();
        uint8_t buf[mtu];
        int accepted = 0;
        while (!accepted) {
            auto t = now();
            auto n = ngtcp2_conn_write_datagram(conn, nullptr, nullptr, buf, mtu, &accepted, 0, 0,
                reinterpret_cast<const uint8_t*>(data.data()), data.size(), t);
            if (n) transmit(buf, n, t);
            else pump(until);
        }
    }
};

} // namespace iroh::detail

namespace iroh {

Endpoint::Endpoint(Address bind, std::optional<Seed> seed)
    : socket_(std::make_shared<detail::Socket>(std::move(bind), seed)) {}

EndpointId Endpoint::id() const { return socket_->identity.id; }
Address Endpoint::local_addr() const { return socket_->address; }
EndpointAddr Endpoint::addr() const {
    if (socket_->relay) return {id(), {}, {socket_->relay->url()}};
    return {id(), {local_addr()}, {}};
}

void Endpoint::use_relay(const std::string& url, const std::string& ca_bundle) {
    if (socket_->active) throw Error("endpoint already in use");
    socket_->relay = std::make_unique<detail::Relay>(socket_->identity, url, ca_bundle, socket_->timeout);
}

void Endpoint::publish(const Pkarr& service, const EndpointAddr& advertised, uint32_t ttl) const {
    detail::publish(service, socket_->identity, advertised, ttl);
}

void Endpoint::use_direct() {
    if (socket_->active) throw Error("endpoint already in use");
    socket_->relay.reset();
}

void Endpoint::set_timeout(uint32_t milliseconds) {
    if (!milliseconds) throw Error("timeout must be positive");
    socket_->timeout = milliseconds;
}

Connection Endpoint::accept(std::string_view alpn, std::optional<EndpointId> peer) {
    auto s = std::make_shared<detail::Session>(socket_);
    s->init(alpn, peer, socket_->deadline(), true);
    return Connection(s);
}

Connection Endpoint::connect(const EndpointAddr& remote, std::string_view alpn) {
    if (socket_->relay) {
        auto s = std::make_shared<detail::Session>(socket_);
        s->init(alpn, remote.id, socket_->deadline(), false);
        return Connection(s);
    }
    auto matches = [&](const Address& a) {
        return a.port && a.ip.contains(':') == (socket_->local.storage.ss_family == AF_INET6);
    };
    size_t remaining = std::count_if(remote.addresses.begin(), remote.addresses.end(), matches);
    auto deadline = socket_->deadline();
    for (const auto& target : remote.addresses) {
        if (!matches(target)) continue;
        auto start = detail::now();
        if (start >= deadline) throw Timeout("dial timed out");
        auto until = start + (deadline - start) / remaining;
        --remaining;
        try {
            auto s = std::make_shared<detail::Session>(socket_);
            s->init(alpn, remote.id, until, false, &target);
            return Connection(s);
        } catch (const Timeout&) {
            if (!remaining) throw;
        } catch (const detail::Unreachable&) {
            if (!remaining) throw;
        }
    }
    throw Error("no direct address for this socket family");
}

Connection::Connection(std::shared_ptr<detail::Session> session) : session_(std::move(session)) {}
EndpointId Connection::remote_id() const { return session_->tls.peer; }
std::string Connection::alpn() const { return session_->tls.alpn; }
bool Connection::hybrid_key_exchange() const {
    return ptls_get_negotiated_group(session_->tls.ctx.ptls) == PTLS_GROUP_X25519MLKEM768;
}
Stream Connection::open_bi() { return Stream(session_, session_->open(false)); }
Stream Connection::open_uni() { return Stream(session_, session_->open(true)); }
Stream Connection::accept_bi() { return Stream(session_, session_->accept(false)); }
Stream Connection::accept_uni() { return Stream(session_, session_->accept(true)); }

void Connection::send_datagram(std::string_view data) { session_->send_datagram(data); }
std::string Connection::read_datagram() {
    auto until = session_->socket->deadline();
    auto& q = session_->datagrams;
    while (q.empty()) session_->pump(until);
    auto data = std::move(q.front());
    q.pop_front();
    return data;
}

void Connection::wait_closed() {
    auto until = session_->socket->deadline();
    try {
        while (!session_->closed) session_->pump(until);
    } catch (const Closed&) {}
}

void Connection::close(uint64_t code) { session_->close(code); }

Stream::Stream(std::shared_ptr<detail::Session> session, int64_t id)
    : session_(std::move(session)), flow_(session_->flows.at(id)), id_(id) {
    flow_->accepted = true;
    if (flow_->retired) session_->retire(id);
}

void Stream::write_all(std::string_view data) { session_->write(id_, *flow_, data, false); }
void Stream::finish() { session_->write(id_, *flow_, {}, true); }

std::string Stream::read(size_t max_bytes) {
    auto& s = *session_;
    if (!max_bytes) throw Error("read size must be positive");
    if ((id_ & 2) && ngtcp2_conn_is_local_stream2(s.conn, id_)) throw Error("send-only stream");
    auto& f = *flow_;
    auto until = s.socket->deadline();
    while (f.received.empty() && !f.fin && !f.reset) s.pump(until);
    if (f.reset) throw Error("stream reset");
    auto data = f.received.substr(0, max_bytes);
    f.received.erase(0, data.size());
    if (!data.empty() && !s.closed) {
        ngtcp2_conn_extend_max_stream_offset(s.conn, id_, data.size());
        ngtcp2_conn_extend_max_offset(s.conn, data.size());
        s.flush();
    }
    return data;
}

std::string Stream::read_to_end(size_t limit) {
    std::string all;
    for (;;) {
        auto chunk = read();
        if (chunk.empty()) return all;
        if (chunk.size() > limit - all.size()) throw Error("stream exceeds read limit");
        all += chunk;
    }
}

}
