#include "relay.hpp"
#include "discovery.hpp"
#include "traversal.hpp"
#include "qad.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <poll.h>
#include <thread>
#include <picoquic_internal.h>

namespace iroh::detail {

using Clock = std::chrono::steady_clock;
using Time = Clock::time_point;
using Lock = std::unique_lock<std::mutex>;
using Millis = std::chrono::milliseconds;
constexpr size_t window = 256 * 1024;

uint64_t now() {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count();
}

namespace {

void validate_alpn(std::string_view name) {
    if (name.empty() || name.size() > 255 || name.contains('\0'))
        throw Error("ALPN must contain 1 to 255 non-NUL bytes");
}

} // namespace

picoquic_quic_t* create_quic(picoquic_stream_data_cb_fn callback, void* arg) {
    // Serialize first use of the process-wide TLS provider registry.
    static std::mutex init;
    std::lock_guard lock(init);
    auto q = picoquic_create(128, nullptr, nullptr, nullptr, nullptr, callback, arg, nullptr,
                             nullptr, nullptr, picoquic_current_time(), nullptr, nullptr, nullptr, 0);
    if (!q) throw Error("cannot initialize QUIC");
    return q;
}

struct Flow {
    std::string received;
    bool fin = false;
    bool finished = false;
    bool reset = false;
    bool stopped = false;
    bool accepted = false;
};

struct State {
    picoquic_cnx_t* conn = nullptr;
    Auth auth;
    Traversal traversal;
    std::string alpn;
    bool client = false;
    bool ready = false;
    bool hybrid = false;
    bool closed = false;
    bool announced = false;
    uint64_t code = 0;
    std::string error;
    std::map<uint64_t, std::shared_ptr<Flow>> flows;
    std::deque<uint64_t> incoming[2];
    std::deque<std::string> datagrams;

    void check() const {
        if (auth.failure) throw Error(auth.failure);
        if (!error.empty()) throw Error(error);
        if (closed || !conn) throw Closed("connection closed");
    }

    bool local(uint64_t id) const { return (id & 1) != client; }

    void retire(uint64_t id, Flow& f) {
        if (!f.accepted) return;
        bool done = (id & 2) ? (local(id) ? f.finished : f.fin || f.reset)
                             : (f.fin || f.reset) && f.finished;
        if (done) flows.erase(id);
    }

    int stream(uint64_t id, uint8_t* bytes, size_t len, picoquic_call_back_event_t event) {
        auto& entry = flows[id];
        if (!entry) {
            if (local(id)) { flows.erase(id); return 0; }
            auto& q = incoming[(id & 2) != 0];
            if (q.size() >= 128) return -1;
            q.push_back(id);
            entry = std::make_shared<Flow>();
        }
        auto& f = *entry;
        if (event == picoquic_callback_stop_sending) {
            f.stopped = true;
            f.finished = true;
            picoquic_reset_stream(conn, id, 0);
        } else if (event == picoquic_callback_stream_reset) {
            f.reset = true;
        } else {
            if (len > window - f.received.size()) return -1;
            if (len) f.received.append(reinterpret_cast<char*>(bytes), len);
            if (event == picoquic_callback_stream_fin) f.fin = true;
            else picoquic_set_app_flow_control(conn, id, 1);
        }
        retire(id, f);
        return 0;
    }
};

// Only the endpoint worker performs network I/O. Its mutex also protects
// picoquic and the per-connection queues accessed by application threads.
struct Socket {
    Identity identity;
    NetAddr local;
    Address address;
    Fd udp, wake_read, wake_write;
    std::mutex mutex;
    std::condition_variable changed;
    std::thread worker;
    bool stopping = false;
    std::string failure;
    uint32_t timeout = 10000;
    bool automatic = false;
    std::vector<Address> candidates;
    std::unique_ptr<Relay> relay;
    std::unique_ptr<Qad> qad;
    std::map<uint16_t, EndpointId> relay_peers;
    std::vector<std::string> protocols;
    std::optional<EndpointId> pin;
    std::map<picoquic_cnx_t*, std::shared_ptr<State>> sessions;
    std::deque<std::shared_ptr<State>> pending;
    std::unique_ptr<picoquic_quic_t, decltype(&picoquic_free)> engine;

    Socket(Address addr, std::optional<Seed>& seed)
        : identity(seed), local(addr), address(std::move(addr)), engine(create_quic(event, this), picoquic_free) {
        udp.value = socket(local.storage.ss_family, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (udp.value < 0) io_error("socket");
        if (bind(udp.value, local.ptr(), local.len) || getsockname(udp.value, local.ptr(), &local.len))
            io_error("bind");
        address = NetAddr::decode(local.ptr());
        if (address.ip != "0.0.0.0" && address.ip != "::") candidates.push_back(address);
        int pipe[2];
        if (pipe2(pipe, O_CLOEXEC | O_NONBLOCK)) io_error("pipe");
        wake_read.value = pipe[0];
        wake_write.value = pipe[1];

        auto q = engine.get();
        configure_tls(q, identity);
        picoquic_set_alpn_select_fn_v2(q, select_protocol);
        picoquic_set_cnx_deleted_callback(q, deleted, this);
        picoquic_set_default_pmtud_policy(q, picoquic_pmtud_blocked);
        picoquic_set_default_multipath_option(q, 1);
        picoquic_set_max_data_control(q, 8 * window);
        auto tp = *picoquic_get_default_tp(q);
        tp.initial_max_streams_bidi = tp.initial_max_streams_uni = 64;
        tp.initial_max_stream_data_bidi_local = tp.initial_max_stream_data_bidi_remote = window;
        tp.initial_max_stream_data_uni = window;
        tp.initial_max_data = 8 * window;
        tp.max_idle_timeout = 30000;
        tp.max_datagram_frame_size = 1200;
        tp.initial_max_path_id = 4;
        picoquic_set_default_tp(q, &tp);
        worker = std::thread([this] { run(); });
    }

    ~Socket() {
        {
            std::lock_guard guard(mutex);
            stopping = true;
            wake();
        }
        worker.join();
    }

    void wake() {
        char c = 0;
        while (::write(wake_write.value, &c, 1) < 0 && errno == EINTR) {}
    }

    Time deadline() const { return Clock::now() + Millis(timeout); }

    void check() const {
        if (!failure.empty()) throw Error(failure);
    }

    void wait(Lock& lock, Time until) {
        check();
        if (Clock::now() >= until) throw Timeout("Iroh operation timed out");
        changed.wait_until(lock, until);
        check();
    }

    void listen(const std::vector<std::string>& alpns, std::optional<EndpointId> peer) {
        for (auto& name : alpns) validate_alpn(name);
        if (peer && *peer == identity.id) throw Error("cannot connect to self");
        protocols = alpns;
        pin = peer;
        picoquic_enforce_client_only(engine.get(), protocols.empty());
        wake();
    }

    std::shared_ptr<State> state(picoquic_cnx_t* c) {
        auto& s = sessions[c];
        if (!s) {
            s = std::make_shared<State>();
            s->conn = c;
            s->client = picoquic_is_client(c);
            s->auth.identity = &identity;
            s->traversal.init(c, udp.value, local);
            if (!s->client) {
                s->auth.expected = pin;
                sockaddr* peer = nullptr;
                picoquic_get_peer_addr(c, &peer);
                if (auto id = relay_peer(peer)) {
                    if (pin && !(*pin == *id)) s->auth.failure = "unexpected relay sender";
                    s->auth.expected = *id;
                }
            }
        }
        return s;
    }

    static size_t select_protocol(picoquic_quic_t* q, picoquic_iovec_t* list, size_t count) {
        auto& self = *static_cast<Socket*>(picoquic_get_default_callback_context(q));
        auto c = picoquic_get_cnx_in_progress(q);
        if (!c) return count;
        auto s = self.state(c);
        for (auto& name : self.protocols) {
            for (size_t i = 0; i < count; ++i) {
                if (name.size() == list[i].len && !memcmp(name.data(), list[i].base, list[i].len)) {
                    s->alpn = name;
                    return i;
                }
            }
        }
        s->auth.failure = "ALPN mismatch";
        return count;
    }

    void announce(const std::shared_ptr<State>& s) {
        if (s->client || s->announced) return;
        s->announced = true;
        if (pending.size() >= 64) {
            if (s->conn && !s->closed) picoquic_close(s->conn, 1);
            return;
        }
        pending.push_back(s);
    }

    static void deleted(picoquic_cnx_t* c, void* arg) {
        auto& self = *static_cast<Socket*>(arg);
        auto pos = self.sessions.find(c);
        if (pos == self.sessions.end()) return;
        auto s = pos->second;
        s->closed = true;
        s->conn = nullptr;
        if (s->auth.failure) self.announce(s);
        self.sessions.erase(pos);
    }

    static int event(picoquic_cnx_t* c, uint64_t id, uint8_t* bytes, size_t len,
                     picoquic_call_back_event_t kind, void* arg, void* context) {
        auto& self = *static_cast<Socket*>(arg);
        auto s = self.state(c);
        switch (kind) {
        case picoquic_callback_ready: {
            auto tls = tls_handle(c);
            auto alpn = ptls_get_negotiated_protocol(tls);
            if (!s->auth.verified || !s->auth.signed_local || !ptls_handshake_is_complete(tls) ||
                !alpn || s->alpn != alpn || s->auth.peer == self.identity.id || s->auth.failure) {
                s->error = "incomplete Iroh authentication";
                self.announce(s);
                return -1;
            }
            s->hybrid = ptls_get_negotiated_group(tls) == PTLS_GROUP_X25519MLKEM768;
            s->ready = true;
            picoquic_enable_keep_alive(c, 5000000);
            self.announce(s);
            break;
        }
        case picoquic_callback_close:
        case picoquic_callback_application_close:
        case picoquic_callback_stateless_reset:
            if (!s->closed) {
                s->closed = true;
                s->code = picoquic_get_application_error(c);
                if (!s->ready) {
                    s->error = "Iroh handshake failed (local " + std::to_string(picoquic_get_local_error(c)) +
                               ", remote " + std::to_string(picoquic_get_remote_error(c)) + ")";
                    self.announce(s);
                }
            }
            break;
        case picoquic_callback_stream_data:
        case picoquic_callback_stream_fin:
        case picoquic_callback_stream_reset:
        case picoquic_callback_stop_sending:
            return s->stream(id, bytes, len, kind);
        case picoquic_callback_n0_address:
            return s->traversal.receive(id, bytes, len);
        case picoquic_callback_n0_probe:
            if (s->ready && !s->closed)
                s->traversal.probe(id, bytes, len, static_cast<sockaddr*>(context));
            break;
        case picoquic_callback_datagram:
            if (s->datagrams.size() == 128) s->datagrams.pop_front();
            s->datagrams.emplace_back(reinterpret_cast<char*>(bytes), len);
            break;
        default: break;
        }
        return 0;
    }

    // Isolate WebSocket identities in a separate address space. A UDP
    // packet is never accepted with a synthetic relay address.
    const EndpointId* relay_peer(const sockaddr* a) const {
        if (!synthetic(a)) return nullptr;
        auto p = relay_peers.find(ntohs(reinterpret_cast<const sockaddr_in6*>(a)->sin6_port));
        return p == relay_peers.end() ? nullptr : &p->second;
    }

    NetAddr label(EndpointId id) {
        uint16_t key = 10240;
        for (auto& [n, peer] : relay_peers) {
            if (peer == id) return NetAddr({"fd69:726f:6800::", n});
            key = n + 1;
        }
        if (relay_peers.size() >= 4096) throw Error("too many relay peers");
        relay_peers[key] = id;
        return NetAddr({"fd69:726f:6800::", key});
    }

    std::vector<Address> advertised() const {
        auto result = candidates;
        if (qad) {
            auto addr = qad->observed();
            if (addr && std::find(result.begin(), result.end(), *addr) == result.end())
                result.insert(result.begin(), *addr);
        }
        return result;
    }

    void receive() {
        uint8_t buf[65536];
        for (unsigned i = 0; i < 64; ++i) {
            NetAddr from;
            auto n = recvfrom(udp.value, buf, sizeof(buf), 0, from.ptr(), &from.len);
            if (n < 0 && (errno == EAGAIN || errno == EINTR)) break;
            if (n < 0) io_error("recvfrom");
            if (!n || synthetic(from.ptr()) || (relay && !automatic)) continue;
            if (qad && qad->receive(from, local, buf, size_t(n))) continue;
            picoquic_incoming_packet(engine.get(), buf, size_t(n), from.ptr(), local.ptr(), 0, 0,
                                     picoquic_current_time());
        }
        if (!relay) return;
        for (unsigned i = 0; i < 64; ++i) {
            EndpointId peer;
            size_t n;
            if (!relay->receive(peer, buf, n, 0)) break;
            auto from = label(peer);
            picoquic_incoming_packet(engine.get(), buf, n, from.ptr(), local.ptr(), 0, 0,
                                     picoquic_current_time());
            if (i == 63) wake();
        }
    }

    void flush() {
        for (unsigned i = 0; i < 64; ++i) {
            uint8_t buf[PICOQUIC_MAX_PACKET_SIZE];
            NetAddr from, to;
            picoquic_cnx_t* c = nullptr;
            int index = 0;
            size_t n = 0;
            int rc = picoquic_prepare_next_packet(engine.get(), picoquic_current_time(), buf, sizeof(buf),
                                                   &n, &to.storage, &from.storage, &index, nullptr, &c);
            if (rc || !n) return;
            if (synthetic(to.ptr())) {
                if (auto peer = relay_peer(to.ptr()); relay && peer) relay->send(*peer, buf, n);
                continue;
            }
            auto len = to.storage.ss_family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
            ssize_t sent;
            do {
                sent = sendto(udp.value, buf, n, MSG_DONTWAIT, to.ptr(), len);
            } while (sent < 0 && errno == EINTR);
            if (sent < 0 && errno != EAGAIN && c) {
                picoquic_notify_destination_unreachable(c, picoquic_current_time(), to.ptr(),
                                                         from.ptr(), index, errno);
            }
        }
        wake();
    }

    void run() {
        try {
            for (;;) {
                Lock lock(mutex);
                char tokens[256];
                while (::read(wake_read.value, tokens, sizeof(tokens)) > 0) {}
                uint64_t next_probe = UINT64_MAX;
                if (!stopping) {
                    receive();
                    if (qad) next_probe = qad->drive(picoquic_current_time(), udp.value, local);
                    auto routes = advertised();
                    for (auto& [c, s] : sessions) {
                        if (s->ready && !s->closed)
                            next_probe = std::min(next_probe, s->traversal.drive(routes, picoquic_current_time()));
                    }
                }
                flush();
                // The engine retires servers itself but leaves client cleanup
                // to the owner after the QUIC draining period.
                for (auto it = sessions.begin(); it != sessions.end();) {
                    auto c = (it++)->first;
                    if (picoquic_is_client(c) && picoquic_get_cnx_state(c) == picoquic_state_disconnected)
                        picoquic_delete_cnx(c);
                }
                changed.notify_all();
                if (stopping) return;
                pollfd fds[] = {{wake_read.value, POLLIN, 0}, {udp.value, POLLIN, 0},
                                {relay ? relay->fd() : -1, POLLIN, 0}};
                auto t = picoquic_current_time();
                auto delay = picoquic_get_next_wake_delay(engine.get(), t, 1000000);
                if (next_probe < t + uint64_t(delay)) delay = next_probe > t ? int64_t(next_probe - t) : 0;
                lock.unlock();
                if (poll(fds, 3, int((delay + 999) / 1000)) < 0 && errno != EINTR) io_error("poll");
            }
        } catch (const std::exception& e) {
            std::lock_guard guard(mutex);
            failure = e.what();
            changed.notify_all();
        }
    }
};

Auth& auth_for(picoquic_cnx_t* c) {
    return static_cast<Socket*>(picoquic_get_callback_context(c))->state(c)->auth;
}

struct Session {
    std::shared_ptr<Socket> socket;
    std::shared_ptr<State> state;

    Session(std::shared_ptr<Socket> s, std::shared_ptr<State> c)
        : socket(std::move(s)), state(std::move(c)) {}

    void close(uint64_t code) {
        std::lock_guard guard(socket->mutex);
        if (state->closed) return;
        state->closed = true;
        state->code = code;
        if (state->conn) picoquic_close(state->conn, code);
        socket->wake();
    }

    ~Session() { close(0); }

    uint64_t open(bool uni) {
        state->check();
        auto id = picoquic_get_next_local_stream_id(state->conn, uni);
        if (picoquic_add_to_stream(state->conn, id, nullptr, 0, 0)) throw Error("cannot open stream");
        state->flows[id] = std::make_shared<Flow>();
        return id;
    }

    uint64_t accept(Lock& lock, bool uni) {
        auto until = socket->deadline();
        auto& q = state->incoming[uni];
        while (q.empty()) {
            state->check();
            socket->wait(lock, until);
        }
        auto id = q.front();
        q.pop_front();
        return id;
    }
};

}

namespace iroh {

Endpoint::Endpoint(Address bind, std::optional<Seed> seed)
    : socket_(std::make_shared<detail::Socket>(std::move(bind), seed)) {}

EndpointId Endpoint::id() const { return socket_->identity.id; }
Address Endpoint::local_addr() const { return socket_->address; }
EndpointAddr Endpoint::addr() const {
    std::lock_guard guard(socket_->mutex);
    EndpointAddr result;
    result.id = id();
    if (!socket_->relay || socket_->automatic) result.addresses = socket_->advertised();
    if (socket_->relay) result.relays.push_back(socket_->relay->url());
    return result;
}

void Endpoint::use_relay(const std::string& url, const std::string& ca_bundle) {
    std::lock_guard guard(socket_->mutex);
    if (!socket_->sessions.empty()) throw Error("endpoint already in use");
    socket_->relay = std::make_unique<detail::Relay>(socket_->identity, url, ca_bundle, socket_->timeout);
    socket_->qad.reset();
    socket_->automatic = false;
    auto tp = *picoquic_get_default_tp(socket_->engine.get());
    tp.n0_max_addresses = 0;
    picoquic_set_default_tp(socket_->engine.get(), &tp);
    socket_->wake();
}

void Endpoint::set_relays(const std::vector<RelayConfig>& relays) {
    if (relays.empty()) return use_direct();
    std::lock_guard guard(socket_->mutex);
    if (!socket_->sessions.empty()) throw Error("endpoint already in use");
    std::string last;
    for (auto& config : relays) {
        try {
            auto relay = std::make_unique<detail::Relay>(socket_->identity, config.url, config.ca_bundle,
                                                        socket_->timeout / relays.size());
            socket_->qad = config.quic_port ? std::make_unique<detail::Qad>(config, *relay) : nullptr;
            socket_->relay = std::move(relay);
            socket_->automatic = true;
            auto tp = *picoquic_get_default_tp(socket_->engine.get());
            tp.n0_max_addresses = detail::Traversal::limit;
            picoquic_set_default_tp(socket_->engine.get(), &tp);
            socket_->wake();
            return;
        } catch (const Error& e) { last = e.what(); }
    }
    throw Error("no available relay: " + last);
}

std::optional<Address> Endpoint::observed_addr() const {
    std::lock_guard guard(socket_->mutex);
    return socket_->qad ? socket_->qad->observed() : std::nullopt;
}

void Endpoint::set_external_addresses(const std::vector<Address>& addresses) {
    std::lock_guard guard(socket_->mutex);
    std::vector<Address> candidates;
    if (socket_->address.ip != "0.0.0.0" && socket_->address.ip != "::")
        candidates.push_back(socket_->address);
    for (auto& addr : addresses) {
        detail::NetAddr a(addr);
        if (!addr.port || a.storage.ss_family != socket_->local.storage.ss_family || detail::synthetic(a.ptr()))
            throw Error("invalid external address");
        auto canonical = detail::NetAddr::decode(a.ptr());
        if (std::find(candidates.begin(), candidates.end(), canonical) == candidates.end())
            candidates.push_back(canonical);
    }
    if (candidates.size() > detail::Traversal::limit) throw Error("too many external addresses");
    socket_->candidates = std::move(candidates);
    socket_->wake();
}

void Endpoint::publish(const Pkarr& service, const EndpointAddr& advertised, uint32_t ttl) const {
    detail::publish(service, socket_->identity, advertised, ttl);
}

void Endpoint::use_direct() {
    std::lock_guard guard(socket_->mutex);
    if (!socket_->sessions.empty()) throw Error("endpoint already in use");
    socket_->relay.reset();
    socket_->qad.reset();
    socket_->automatic = false;
    auto tp = *picoquic_get_default_tp(socket_->engine.get());
    tp.n0_max_addresses = 0;
    picoquic_set_default_tp(socket_->engine.get(), &tp);
    socket_->wake();
}

void Endpoint::set_timeout(uint32_t milliseconds) {
    if (!milliseconds) throw Error("timeout must be positive");
    std::lock_guard guard(socket_->mutex);
    socket_->timeout = milliseconds;
}

void Endpoint::listen(const std::vector<std::string>& alpns) {
    std::lock_guard guard(socket_->mutex);
    socket_->listen(alpns, std::nullopt);
}

Connection Endpoint::accept(std::string_view alpn, std::optional<EndpointId> peer) {
    {
        std::lock_guard guard(socket_->mutex);
        socket_->listen({std::string(alpn)}, peer);
    }
    auto c = accept();
    if (c.alpn() != alpn) throw Error("ALPN mismatch");
    if (peer && !(c.remote_id() == *peer)) throw Error("peer endpoint ID mismatch");
    return c;
}

Connection Endpoint::accept() {
    auto& sock = *socket_;
    detail::Lock lock(sock.mutex);
    if (sock.protocols.empty()) throw Error("call listen before accepting connections");
    auto until = sock.deadline();
    while (sock.pending.empty()) sock.wait(lock, until);
    auto s = sock.pending.front();
    sock.pending.pop_front();
    s->check();
    return Connection(std::make_shared<detail::Session>(socket_, s));
}

Connection Endpoint::connect(const EndpointAddr& remote, std::string_view alpn) {
    detail::validate_alpn(alpn);
    if (remote.id == id()) throw Error("cannot connect to self");
    auto& sock = *socket_;
    detail::Lock lock(sock.mutex);
    sock.check();
    std::vector<detail::NetAddr> targets;
    if (!sock.relay || sock.automatic) {
        for (auto& a : remote.addresses) {
            if (!a.port || a.ip.contains(':') != (sock.local.storage.ss_family == AF_INET6)) continue;
            detail::NetAddr target(a);
            if (!detail::synthetic(target.ptr())) targets.push_back(target);
        }
    }
    if (sock.relay && (!sock.automatic ||
        std::find(remote.relays.begin(), remote.relays.end(), sock.relay->url()) != remote.relays.end()))
        targets.push_back(sock.label(remote.id));
    if (targets.empty()) throw Error("no direct address for this socket family");
    auto deadline = sock.deadline();
    auto remaining = targets.size();
    for (auto& target : targets) {
        auto start = detail::Clock::now();
        auto until = start + (deadline - start) / int64_t(remaining--);
        if (remaining) until = std::min(until, start + detail::Millis(750));
        auto c = picoquic_create_cnx(sock.engine.get(), picoquic_null_connection_id, picoquic_null_connection_id,
                                    target.ptr(), picoquic_current_time(), 1, nullptr, std::string(alpn).c_str(), 1);
        if (!c) throw Error("cannot allocate QUIC connection");
        auto s = sock.state(c);
        s->auth.expected = remote.id;
        s->alpn = std::string(alpn);
        picoquic_set_local_addr(c, sock.local.ptr());
        try {
            if (picoquic_start_client_cnx(c)) throw Error("cannot initiate TLS handshake");
            sock.wake();
            while (!s->ready) {
                s->check();
                sock.wait(lock, until);
            }
            s->check();
            return Connection(std::make_shared<detail::Session>(socket_, s));
        } catch (const Timeout&) {
            if (s->conn) picoquic_delete_cnx(s->conn);
            if (!remaining) throw;
        } catch (...) {
            if (s->conn && !s->closed) picoquic_close(s->conn, 1);
            sock.wake();
            throw;
        }
    }
    throw Timeout("dial timed out");
}

Connection::Connection(std::shared_ptr<detail::Session> session) : session_(std::move(session)) {}
EndpointId Connection::remote_id() const { return session_->state->auth.peer; }
std::string Connection::alpn() const { return session_->state->alpn; }
bool Connection::hybrid_key_exchange() const { return session_->state->hybrid; }

bool Connection::multipath() const {
    std::lock_guard guard(session_->socket->mutex);
    session_->state->check();
    return session_->state->conn->is_multipath_enabled;
}

std::vector<Path> Connection::paths() const {
    auto& sock = *session_->socket;
    std::lock_guard guard(sock.mutex);
    session_->state->check();
    auto c = session_->state->conn;
    std::vector<Path> paths;
    for (int i = 0; i < c->nb_paths; ++i) {
        auto p = c->path[i];
        if (p->path_is_demoted || !p->first_tuple->challenge_verified) continue;
        Path info{p->unique_path_id, {}, {}, !p->path_is_backup && p->nb_retransmit < 2,
                  p->smoothed_rtt, p->bytes_sent, p->received};
        auto peer = reinterpret_cast<sockaddr*>(&p->first_tuple->peer_addr);
        if (detail::synthetic(peer)) info.relay = sock.relay->url();
        else info.remote = detail::NetAddr::decode(peer);
        paths.push_back(info);
    }
    return paths;
}

void Connection::wait_direct() {
    auto& sock = *session_->socket;
    detail::Lock lock(sock.mutex);
    auto until = sock.deadline();
    for (;;) {
        session_->state->check();
        if (session_->state->traversal.has_direct()) return;
        sock.wait(lock, until);
    }
}

void Connection::open_path(const Address& remote) {
    auto& sock = *session_->socket;
    detail::Lock lock(sock.mutex);
    auto& s = *session_->state;
    auto until = sock.deadline();
    for (;;) {
        s.check();
        int rc = s.traversal.open(remote);
        if (rc == 0) {
            sock.wake();
            return;
        }
        if (rc != PICOQUIC_ERROR_PATH_CID_BLOCKED && rc != PICOQUIC_ERROR_PATH_ID_BLOCKED)
            throw Error("cannot open QUIC path");
        sock.wait(lock, until);
    }
}

void Connection::abandon_path(uint64_t id) {
    std::lock_guard guard(session_->socket->mutex);
    session_->state->check();
    if (picoquic_abandon_path(session_->state->conn, id, 0, picoquic_current_time()))
        throw Error("cannot abandon QUIC path");
    session_->socket->wake();
}

Stream Connection::open_bi() {
    std::lock_guard guard(session_->socket->mutex);
    return Stream(session_, session_->open(false));
}
Stream Connection::open_uni() {
    std::lock_guard guard(session_->socket->mutex);
    return Stream(session_, session_->open(true));
}
Stream Connection::accept_bi() {
    detail::Lock lock(session_->socket->mutex);
    return Stream(session_, session_->accept(lock, false));
}
Stream Connection::accept_uni() {
    detail::Lock lock(session_->socket->mutex);
    return Stream(session_, session_->accept(lock, true));
}

void Connection::send_datagram(std::string_view data) {
    std::lock_guard guard(session_->socket->mutex);
    auto& s = *session_->state;
    s.check();
    auto params = picoquic_get_transport_parameters(s.conn, 0);
    if (data.size() > 1150 || data.size() + 3 > params->max_datagram_frame_size)
        throw Error("datagram unsupported or too large");
    if (picoquic_queue_datagram_frame(s.conn, data.size(), reinterpret_cast<const uint8_t*>(data.data())))
        throw Error("cannot enqueue QUIC datagram");
    session_->socket->wake();
}

std::string Connection::read_datagram() {
    auto& sock = *session_->socket;
    detail::Lock lock(sock.mutex);
    auto until = sock.deadline();
    auto& q = session_->state->datagrams;
    while (q.empty()) {
        session_->state->check();
        sock.wait(lock, until);
    }
    auto data = std::move(q.front());
    q.pop_front();
    return data;
}

void Connection::wait_closed() {
    auto& sock = *session_->socket;
    detail::Lock lock(sock.mutex);
    auto until = sock.deadline();
    while (!session_->state->closed) sock.wait(lock, until);
}

bool Connection::is_closed() const {
    std::lock_guard guard(session_->socket->mutex);
    return session_->state->closed;
}

uint64_t Connection::close_code() const {
    std::lock_guard guard(session_->socket->mutex);
    return session_->state->code;
}

void Connection::close(uint64_t code) { session_->close(code); }

Stream::Stream(std::shared_ptr<detail::Session> session, int64_t id)
    : session_(std::move(session)), flow_(session_->state->flows.at(id)), id_(id) {
    flow_->accepted = true;
    session_->state->retire(id, *flow_);
}

void Stream::write_all(std::string_view data) {
    auto& sock = *session_->socket;
    detail::Lock lock(sock.mutex);
    auto& s = *session_->state;
    if ((id_ & 2) && !s.local(id_)) throw Error("receive-only stream");
    auto until = sock.deadline();
    do {
        s.check();
        if (flow_->finished || flow_->stopped) throw Error("stream is not writable");
        if (s.conn->nb_bytes_queued > picoquic_get_data_sent(s.conn) + detail::window) {
            sock.wait(lock, until);
            continue;
        }
        size_t len = std::min<size_t>(65536, data.size());
        if (len && picoquic_add_to_stream(s.conn, id_, reinterpret_cast<const uint8_t*>(data.data()), len, 0))
            throw Error("stream write failed");
        data.remove_prefix(len);
        sock.wake();
    } while (!data.empty());
}

void Stream::finish() {
    std::lock_guard guard(session_->socket->mutex);
    auto& s = *session_->state;
    s.check();
    if ((id_ & 2) && !s.local(id_)) throw Error("receive-only stream");
    if (flow_->finished || picoquic_add_to_stream(s.conn, id_, nullptr, 0, 1))
        throw Error("stream is not writable");
    flow_->finished = true;
    s.retire(id_, *flow_);
    session_->socket->wake();
}

void Stream::reset(uint64_t code) {
    std::lock_guard guard(session_->socket->mutex);
    auto& s = *session_->state;
    s.check();
    if ((id_ & 2) && !s.local(id_)) throw Error("receive-only stream");
    if (picoquic_reset_stream(s.conn, id_, code)) throw Error("cannot reset stream");
    flow_->finished = true;
    s.retire(id_, *flow_);
    session_->socket->wake();
}

void Stream::stop(uint64_t code) {
    std::lock_guard guard(session_->socket->mutex);
    auto& s = *session_->state;
    s.check();
    if ((id_ & 2) && s.local(id_)) throw Error("send-only stream");
    if (picoquic_stop_sending(s.conn, id_, code)) throw Error("cannot stop stream");
    session_->socket->wake();
}

std::string Stream::read(size_t max_bytes) {
    if (!max_bytes) throw Error("read size must be positive");
    auto& sock = *session_->socket;
    detail::Lock lock(sock.mutex);
    auto& s = *session_->state;
    if ((id_ & 2) && s.local(id_)) throw Error("send-only stream");
    auto& f = *flow_;
    auto until = sock.deadline();
    while (f.received.empty() && !f.fin && !f.reset) {
        s.check();
        sock.wait(lock, until);
    }
    if (f.reset) throw Error("stream reset");
    auto data = f.received.substr(0, max_bytes);
    f.received.erase(0, data.size());
    if (!f.fin && !s.closed) {
        picoquic_open_flow_control(s.conn, id_, detail::window - f.received.size());
        sock.wake();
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
