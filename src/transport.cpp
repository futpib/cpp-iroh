#include "relay.hpp"
#include "discovery.hpp"
#include "traversal.hpp"
#include "relay_link.hpp"
#include "monitor.hpp"
#include "custom.hpp"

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
#include <picoquic_crypto_provider_api.h>
#include <picoquic_bbr.h>
#include <picoquic_cubic.h>
#include <picoquic_newreno.h>

namespace iroh::detail {

using Clock = std::chrono::steady_clock;
using Time = Clock::time_point;
using Lock = std::unique_lock<std::mutex>;
using Millis = std::chrono::milliseconds;
using Hooks = std::vector<std::shared_ptr<const EndpointHooks>>;

uint64_t now() {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count();
}

namespace {

void validate_code(uint64_t code) {
    if (code >= (1ULL << 62)) throw Error("QUIC application error code exceeds 62 bits");
}

void validate_close(uint64_t code, std::string_view reason) {
    validate_code(code);
    if (reason.size() > 1024) throw Error("close reason exceeds 1024 bytes");
}

void validate_alpn(std::string_view name) {
    if (name.empty() || name.size() > 255)
        throw Error("ALPN must contain 1 to 255 bytes");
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
    StreamAffinity affinity;
    uint8_t priority = PICOQUIC_DEFAULT_STREAM_PRIORITY;
    bool fin = false;
    bool finished = false;
    bool cancelled = false;
    bool released = false;
    std::optional<uint64_t> reset, stopped;
    bool accepted = false;
    size_t offset = 0;
    size_t credit = 0;

    size_t available() const { return received.size() - offset; }
};

template<class T> struct CloseSignal {
    std::promise<T> promise;
    std::shared_future<T> future = promise.get_future().share();
};

struct State {
    picoquic_cnx_t* conn = nullptr;
    TransportConfig limits;
    uint64_t serial = 0;
    ConnectionStats counters;
    bool reported_closed = false;
    std::optional<CloseSignal<CloseInfo>> ending;
    Auth auth;
    Traversal traversal;
    std::string relay;
    std::vector<std::string> relay_choices;
    std::deque<CustomAddr> custom_choices;
    uint64_t custom_at = 0;
    uint64_t backup_at = 0;
    std::string alpn;
    std::vector<std::string> offers;
    bool client = false;
    bool sent_packet = false;
    int route_error = 0;
    bool ready = false;
    bool hybrid = false;
    CipherSuite cipher{};
    bool resumed = false;
    bool early_data = false;
    bool closed = false;
    bool announced = false;
    uint64_t code = 0;
    std::string error, reason;
    std::map<uint64_t, std::shared_ptr<Flow>> flows;
    std::deque<uint64_t> incoming[2];
    std::deque<std::string> datagrams;

    std::optional<size_t> max_datagram_size() const {
        check();
        if (!limits.datagrams) return std::nullopt;
        auto size = conn->remote_parameters.max_datagram_frame_size;
        if (size < 2) return std::nullopt;
        // Each DATAGRAM carries a type and a one- or two-byte length.
        if (size < 67) return std::min<size_t>(63, size - 2);
        return std::min<size_t>(1150, size - 3);
    }

    size_t datagram_space() const {
        size_t used = 0;
        for (auto p = conn->first_datagram; p; p = p->next_misc_frame)
            used += sizeof(*p) + p->length;
        return limits.datagram_send_buffer - used;
    }

    static size_t cost(size_t payload) {
        return sizeof(picoquic_misc_frame_header_t) + (payload < 64 ? 2 : 3) + payload;
    }

    void validate_datagram(size_t size) const {
        auto limit = max_datagram_size();
        if (!limit || size > *limit) throw Error("datagram unsupported or too large");
    }

    void queue_datagram(std::string_view data, size_t& space) {
        auto required = cost(data.size());
        while (required > space) {
            auto head = conn->first_datagram;
            if (!head) throw Error("datagram send buffer too small");
            space += sizeof(*head) + head->length;
            picoquic_delete_misc_or_dg(&conn->first_datagram, &conn->last_datagram, head);
            ++counters.datagrams_evicted;
        }
        if (picoquic_queue_datagram_frame(conn, data.size(), reinterpret_cast<const uint8_t*>(data.data())))
            throw Error("cannot enqueue QUIC datagram");
        space -= required;
        ++counters.datagrams_queued;
    }

    ConnectionStats stats() const {
        auto result = counters;
        if (conn) {
            result.packets_sent = conn->nb_packets_sent;
            result.packets_received = conn->nb_packets_received;
            result.retransmissions = conn->nb_retransmission_total;
            result.stream_bytes_sent = conn->data_sent;
            result.stream_bytes_received = conn->data_received;
        }
        return result;
    }

    Event notification(EventKind kind) const {
        return {kind, auth.peer, !client, serial, alpn};
    }

    void check() const {
        if (auth.failure) throw Error(auth.failure);
        if (!error.empty()) throw Error(error);
        if (closed || !conn) throw Closed("connection closed");
    }

    void close(uint64_t app_code, std::string_view message) {
        if (closed) return;
        closed = true;
        code = app_code;
        reason = std::string(message);
        if (conn) {
            conn->application_reason_length = reason.size();
            picoquic_close_ex(conn, code, reason.c_str());
        }
    }

    bool local(uint64_t id) const { return (id & 1) != client; }

    picoquic_stream_head_t* sending_stream(uint64_t id) const {
        check();
        if ((id & 2) && !local(id)) throw Error("receive-only stream");
        auto stream = picoquic_find_stream(conn, id);
        if (!stream || stream->reset_requested) throw Error("stream is closed");
        return stream;
    }

    void check_path(uint64_t id) const {
        check();
        int i = picoquic_find_path_by_unique_id(conn, id);
        if (i < 0 || conn->path[i]->path_is_demoted || conn->path[i]->is_abandon_requested ||
            !conn->path[i]->first_tuple->challenge_verified) throw Error("unknown or unvalidated path");
    }

    void retire(uint64_t id, Flow& f) {
        if (!f.accepted) return;
        bool sent = f.cancelled || f.stopped || f.released;
        bool done = (id & 2) ? (local(id) ? sent : f.fin || f.reset)
                             : (f.fin || f.reset) && sent;
        if (done) flows.erase(id);
    }

    // The lifetime count includes data discarded by RESET_STREAM. Measure
    // only pending writes so cancellation cannot starve unrelated streams.
    size_t send_capacity(uint64_t id) const {
        size_t total = 0, own = 0;
        for (auto stream = picoquic_first_stream(conn); stream; stream = picoquic_next_stream(stream)) {
            if (stream->reset_requested) continue;
            for (auto p = stream->send_queue; p; p = p->next_stream_data) {
                auto len = size_t(p->length - p->offset);
                total += len;
                if (stream->stream_id == id) own += len;
                if (total >= limits.send_window || own >= limits.stream_window) return 0;
            }
        }
        return std::min(limits.stream_window - own, limits.send_window - total);
    }

    int stream(uint64_t id, uint8_t* bytes, size_t len, picoquic_call_back_event_t event) {
        auto& entry = flows[id];
        if (!entry) {
            if (local(id)) { flows.erase(id); return 0; }
            auto& q = incoming[(id & 2) != 0];
            auto limit = (id & 2) ? limits.max_uni_streams : limits.max_bi_streams;
            if (q.size() >= std::max<size_t>(128, limit)) return -1;
            q.push_back(id);
            entry = std::make_shared<Flow>();
        }
        auto& f = *entry;
        if (event == picoquic_callback_stop_sending) {
            auto stream = picoquic_find_stream(conn, id);
            f.stopped = stream ? stream->remote_stop_error : 0;
            f.finished = true;
            picoquic_reset_stream(conn, id, *f.stopped);
        } else if (event == picoquic_callback_stream_reset) {
            f.reset = picoquic_get_remote_stream_error(conn, id);
        } else {
            if (len > limits.stream_window - f.available()) return -1;
            if (len) f.received.append(reinterpret_cast<char*>(bytes), len);
            if (event == picoquic_callback_stream_fin) f.fin = true;
            else {
                picoquic_set_app_flow_control(conn, id, 1);
                if (len) traversal.received_data();
            }
        }
        retire(id, f);
        return 0;
    }
};

// Only the endpoint worker performs network I/O. Its mutex also protects
// picoquic and the per-connection queues accessed by application threads.
struct Socket {
    Identity identity;
    Tickets tickets;
    Bindings sockets;
    TransportConfig limits;
    bool batching = true;
    NetworkMonitor monitor;
    uint64_t refresh_at = 0;
    UdpPort* receiving = nullptr;
    NetAddr relay_local{{"fd69:726f:6800::", 1}};
    NetAddr custom_local{{"fd69:726f:6801::", 1}};
    Fd wake_read, wake_write;
    std::mutex mutex, shutdown_mutex;
    std::condition_variable changed;
    std::thread worker;
    bool closing = false;
    CloseSignal<void> ending;
    bool stopping = false;
    std::string failure;
    uint32_t timeout = 10000;
    bool automatic = false;
    bool relay_only = false;
    std::optional<LocalAddresses> interfaces;
    std::vector<Address> candidates;
    struct RelayPeer {
        EndpointId id;
        std::string url;
        bool retained = false;
    };
    std::vector<std::unique_ptr<RelayLink>> links;
    std::map<uint16_t, RelayPeer> relay_peers;
    std::map<std::array<uint8_t, 32>, uint16_t> relay_ports;
    struct CustomPeer {
        CustomAddr address;
        CustomPort* port;
        bool retained = false;
    };
    std::map<uint64_t, std::shared_ptr<CustomPort>> transports;
    std::map<uint16_t, CustomPeer> custom_peers;
    std::map<CustomAddr, uint16_t> custom_ports;
    uint16_t next_port = 10240;
    std::vector<std::string> protocols;
    std::optional<EndpointId> pin;
    Hooks hooks;
    IncomingPolicy admission;
    std::optional<DiscoveryConfig> directory;
    std::optional<std::string> user_data;
    std::unique_ptr<Publisher> publisher;
    EndpointMetrics metrics;
    uint64_t next_serial = 1;
    Observers observers;
    std::map<picoquic_cnx_t*, std::shared_ptr<State>> sessions;
    std::deque<std::shared_ptr<State>> pending;
    std::unique_ptr<picoquic_quic_t, decltype(&picoquic_free)> engine;

    Socket(std::optional<Address> addr, std::optional<Seed>& seed)
        : identity(seed), engine(create_quic(event, this), picoquic_free) {
        if (addr) add_bind(*addr);
        int pipe[2];
        if (pipe2(pipe, O_CLOEXEC | O_NONBLOCK)) io_error("pipe");
        wake_read.value = pipe[0];
        wake_write.value = pipe[1];

        auto q = engine.get();
        configure_tls(q, identity);
        picoquic_enforce_client_only(q, 1);
        picoquic_set_alpn_select_fn_v2(q, select_protocol);
        q->n0_incoming = incoming;
        picoquic_set_cnx_deleted_callback(q, deleted, this);
        picoquic_set_default_pmtud_policy(q, picoquic_pmtud_blocked);
        configure_transport(TransportConfig{});
        worker = std::thread([this] { run(); });
    }

    static const picoquic_congestion_algorithm_t* controller(const TransportConfig& config) {
        if (config.stream_window < 4096 || config.receive_window < config.stream_window ||
            config.send_window < config.stream_window || config.receive_window > (1ULL << 40) ||
            config.send_window > (1ULL << 40))
            throw Error("invalid stream windows");
        if (config.datagrams && (!config.datagram_receive_queue || config.datagram_send_buffer < 1200))
            throw Error("invalid datagram limits");
        if (config.idle_timeout_ms && config.keep_alive_ms >= config.idle_timeout_ms)
            throw Error("keepalive must precede the idle timeout");
        switch (config.congestion_control) {
        case CongestionControl::new_reno: return picoquic_newreno_algorithm;
        case CongestionControl::cubic: return picoquic_cubic_algorithm;
        case CongestionControl::bbr: return picoquic_bbr_algorithm;
        default: throw Error("unknown congestion controller");
        }
    }

    picoquic_tp_t parameters(const TransportConfig& limits) const {
        auto tp = *picoquic_get_default_tp(engine.get());
        tp.initial_max_streams_bidi = limits.max_bi_streams;
        tp.initial_max_streams_uni = limits.max_uni_streams;
        tp.initial_max_stream_data_bidi_local = tp.initial_max_stream_data_bidi_remote = limits.stream_window;
        tp.initial_max_stream_data_uni = limits.stream_window;
        tp.initial_max_data = limits.receive_window;
        tp.max_idle_timeout = limits.idle_timeout_ms;
        tp.max_datagram_frame_size = limits.datagrams ? 1200 : 0;
        tp.initial_max_path_id = limits.multipath ? 4 : 0;
        tp.n0_max_addresses = automatic && limits.multipath ? Traversal::limit : 0;
        return tp;
    }

    void configure_transport(const TransportConfig& config) {
        ensure_open();
        if (!sessions.empty()) throw Error("endpoint already in use");
        auto q = engine.get();
        picoquic_set_default_congestion_algorithm(q, controller(config));
        limits = config;
        picoquic_set_default_multipath_option(q, limits.multipath);
        picoquic_set_max_data_control(q, limits.receive_window);
        auto tp = parameters(limits);
        picoquic_set_default_tp(q, &tp);
        tickets.clear();
    }

    Address add_bind(const Address& addr) {
        auto port = std::make_unique<UdpPort>(addr);
        if (!batching) port->batching(false);
        if (!port->wildcard() && std::find(candidates.begin(), candidates.end(), port->bound) == candidates.end()) {
            if (candidates.size() >= Traversal::limit) throw Error("too many local addresses");
            candidates.push_back(port->bound);
        }
        auto bound = port->bound;
        sockets.ports.push_back(std::move(port));
        if (interfaces) interfaces = local_addresses(sockets).value_or(LocalAddresses{});
        return bound;
    }

    Address external_address(const Address& addr) {
        NetAddr a(addr);
        if (!addr.port || !sockets.find(a.storage.ss_family) || synthetic(a.ptr()))
            throw Error("invalid external address");
        auto canonical = NetAddr::decode(a.ptr());
        if (canonical.ip == "0.0.0.0" || canonical.ip == "::") throw Error("invalid external address");
        return canonical;
    }

    ~Socket() {
        if (!worker.joinable()) return;
        {
            std::lock_guard guard(mutex);
            begin_close();
            stopping = true;
            wake();
        }
        worker.join();
        for (auto& [id, port] : transports) port->close();
    }

    void begin_close() {
        if (closing) return;
        closing = true;
        ending.promise.set_value();
    }

    void close(uint64_t code, std::string_view reason) {
        validate_close(code, reason);
        std::lock_guard shutdown(shutdown_mutex);
        if (!worker.joinable()) return;
        Lock lock(mutex);
        begin_close();
        picoquic_enforce_client_only(engine.get(), 1);
        pending.clear();
        for (auto& [c, s] : sessions) {
            s->close(code, reason);
            report_closed(*s);
        }
        observers.close();
        changed.notify_all();
        wake();
        // Keep servicing the QUIC draining period while other callers see Closed.
        changed.wait_for(lock, Millis(std::min(timeout, 3000u)),
                         [this] { return sessions.empty() || !failure.empty(); });
        stopping = true;
        wake();
        lock.unlock();
        worker.join();
        lock.lock();
        engine.reset();
        for (auto& [id, port] : transports) port->close();
        tickets.clear();
        for (auto& port : sockets.ports) port->fd.reset();
        monitor.fd.reset();
        auto retired = std::move(links);
        auto old_publisher = std::move(publisher);
        auto retired_hooks = std::move(hooks);
        lock.unlock();
    }

    void ensure_open() const {
        if (closing) throw Closed("endpoint closed");
        check();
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
        ensure_open();
        for (auto& name : alpns) validate_alpn(name);
        if (peer && *peer == identity.id) throw Error("cannot connect to self");
        protocols = alpns;
        pin = peer;
        picoquic_enforce_client_only(engine.get(), protocols.empty());
        changed.notify_all();
        wake();
    }

    std::shared_ptr<State> state(picoquic_cnx_t* c) {
        auto& s = sessions[c];
        if (!s) {
            s = std::make_shared<State>();
            s->limits = limits;
            s->serial = next_serial++;
            s->conn = c;
            s->client = picoquic_is_client(c);
            s->auth.identity = &identity;
            s->auth.tickets = &tickets;
            s->traversal.init(c, sockets);
            if (!s->client) {
                s->auth.expected = pin;
                sockaddr* peer = nullptr;
                picoquic_get_peer_addr(c, &peer);
                if (auto id = relay_peer(peer)) {
                    if (pin && !(*pin == id->id)) s->auth.failure = "unexpected relay sender";
                    s->auth.expected = id->id;
                }
            }
        }
        return s;
    }

    static int incoming(picoquic_quic_t* q, const sockaddr* source, int validated) {
        auto& self = *static_cast<Socket*>(picoquic_get_default_callback_context(q));
        const auto& policy = self.admission;
        auto action = relay_address(source) ? policy.relay : custom_address(source) ? policy.custom : policy.ip;
        if (action == IncomingAction::ignore) {
            ++self.metrics.incoming_ignored;
            return PICOQUIC_ERROR_DETECTED;
        }
        if (action == IncomingAction::reject || self.pending.size() >= policy.max_pending) {
            ++self.metrics.incoming_refused;
            return PICOQUIC_ERROR_SERVER_BUSY;
        }
        if (action == IncomingAction::retry && !validated) {
            ++self.metrics.incoming_retried;
            return PICOQUIC_ERROR_RETRY_NEEDED;
        }
        return 0;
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
        if (closing || s->client || s->announced) return;
        s->announced = true;
        if (pending.size() >= admission.max_pending) {
            if (s->conn && !s->closed) picoquic_close(s->conn, 1);
            return;
        }
        pending.push_back(s);
    }

    void report_closed(State& s) {
        if (!s.ready || s.reported_closed) return;
        s.reported_closed = true;
        ++metrics.closed;
        if (s.ending) s.ending->promise.set_value({s.code, s.reason, s.stats()});
        if (observers.readers.empty()) return;
        auto event = s.notification(EventKind::closed);
        event.code = s.code;
        event.reason = s.reason;
        event.stats = s.stats();
        observers.send(event);
    }

    static void deleted(picoquic_cnx_t* c, void* arg) {
        auto& self = *static_cast<Socket*>(arg);
        auto pos = self.sessions.find(c);
        if (pos == self.sessions.end()) return;
        auto s = pos->second;
        s->closed = true;
        s->counters = s->stats();
        s->conn = nullptr;
        if (!s->ready) ++self.metrics.handshake_failures;
        self.report_closed(*s);
        if (s->auth.failure) self.announce(s);
        self.sessions.erase(pos);
    }

    static int event(picoquic_cnx_t* c, uint64_t id, uint8_t* bytes, size_t len,
                     picoquic_call_back_event_t kind, void* arg, void* context) {
        auto& self = *static_cast<Socket*>(arg);
        auto s = self.state(c);
        switch (kind) {
        case picoquic_callback_request_alpn_list: {
            auto tls = reinterpret_cast<picoquic_tls_ctx_t*>(bytes);
            if (!tls || s->offers.empty() || s->offers.size() > tls->alpn_vec_size) return -1;
            tls->alpn_count = 0;
            for (auto& name : s->offers)
                tls->alpn_vec[tls->alpn_count++] = ptls_iovec_init(name.data(), name.size());
            break;
        }
        case picoquic_callback_ready: {
            auto tls = tls_handle(c);
            auto alpn = ptls_get_negotiated_protocol(tls);
            if (s->client && alpn) {
                std::string_view name(alpn, ptls_get_negotiated_protocol_length(tls));
                if (std::find(s->offers.begin(), s->offers.end(), name) != s->offers.end())
                    s->alpn = std::string(name);
            }
            if (!s->auth.authenticated(tls) || !alpn ||
                s->alpn != std::string_view(alpn, ptls_get_negotiated_protocol_length(tls))) {
                s->error = "incomplete Iroh authentication";
                self.announce(s);
                return -1;
            }
            s->hybrid = ptls_get_negotiated_group(tls) == PTLS_GROUP_X25519MLKEM768;
            s->cipher = CipherSuite(ptls_get_cipher(tls)->id);
            s->resumed = ptls_is_psk_handshake(tls);
            s->early_data = s->client ? c->zero_rtt_data_accepted && c->nb_zero_rtt_sent
                                      : c->nb_zero_rtt_received != 0;
            s->ready = true;
            if (s->client) ++self.metrics.outgoing;
            else ++self.metrics.incoming;
            if (!self.observers.readers.empty()) self.observers.send(s->notification(EventKind::connected));
            if (s->limits.keep_alive_ms) picoquic_enable_keep_alive(c, uint64_t(s->limits.keep_alive_ms) * 1000);
            self.announce(s);
            break;
        }
        case picoquic_callback_close:
        case picoquic_callback_application_close:
        case picoquic_callback_stateless_reset:
            if (!s->closed) {
                s->closed = true;
                s->code = picoquic_get_application_error(c);
                if (c->remote_error_reason) s->reason.assign(c->remote_error_reason, c->remote_reason_length);
                if (!s->ready) {
                    s->error = "Iroh handshake failed (local " + std::to_string(picoquic_get_local_error(c)) +
                               ", remote " + std::to_string(picoquic_get_remote_error(c)) + ")";
                    self.announce(s);
                }
            }
            self.report_closed(*s);
            break;
        case picoquic_callback_stream_released:
            if (auto it = s->flows.find(id); it != s->flows.end()) {
                it->second->released = true;
                s->retire(id, *it->second);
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
                s->traversal.probe(id, bytes, len, static_cast<sockaddr*>(context), self.receiving);
            break;
        case picoquic_callback_datagram:
            if (!s->limits.datagrams) return -1;
            ++s->counters.datagrams_received;
            if (s->datagrams.size() == s->limits.datagram_receive_queue) {
                ++s->counters.datagrams_dropped;
                s->datagrams.pop_front();
            }
            s->datagrams.emplace_back(reinterpret_cast<char*>(bytes), len);
            break;
        default: break;
        }
        return 0;
    }

    void configure_relays(const std::vector<RelayConfig>& configs, bool automatic_mode,
                          bool wait_for_registration = true) {
        ensure_open();
        if (!sessions.empty()) throw Error("endpoint already in use");
        std::vector<std::unique_ptr<RelayLink>> next;
        for (auto config : configs) {
            config.url = relay_url(config.url);
            if (std::any_of(next.begin(), next.end(), [&](auto& l) { return l->url() == config.url; }))
                throw Error("duplicate relay");
            next.push_back(std::make_unique<RelayLink>(identity, std::move(config), wake_write.value, timeout));
        }
        if (wait_for_registration && !next.empty()) {
            std::string last;
            bool available = false;
            for (auto& link : next) {
                auto err = link->wait_registration();
                if (err.empty()) available = true;
                else last = std::move(err);
            }
            if (!available) throw Error("no available relay: " + last);
        }
        links = std::move(next);
        relay_peers.clear();
        relay_ports.clear();
        relay_only = !links.empty() && !automatic_mode;
        set_automatic(automatic_mode);
    }

    void set_automatic(bool automatic_mode) {
        automatic = automatic_mode;
        auto tp = *picoquic_get_default_tp(engine.get());
        tp.n0_max_addresses = automatic && limits.multipath ? Traversal::limit : 0;
        picoquic_set_default_tp(engine.get(), &tp);
        wake();
    }

    // Keep URLs on connections and queued dials so removing a registration
    // cannot silently retarget an in-flight packet to another relay.
    RelayLink* find_link(const std::string& url) const {
        for (auto& link : links) if (link->url() == url) return link.get();
        return nullptr;
    }

    bool relay_online(const State& s) const {
        auto link = find_link(s.relay);
        return link && link->online();
    }

    RelayLink* alternative(const State& s, const std::string& exclude = {}) const {
        for (auto& link : links) {
            const auto& url = link->url();
            if (url == exclude) continue;
            if (std::find(s.relay_choices.begin(), s.relay_choices.end(), url) != s.relay_choices.end() &&
                link->online()) return link.get();
        }
        return nullptr;
    }

    // A synthetic address represents the remote endpoint, so a change of
    // WebSocket leaves QUIC's validated relay path and packet numbers intact.
    RelayPeer* relay_peer(const sockaddr* a) {
        if (!relay_address(a)) return nullptr;
        auto p = relay_peers.find(ntohs(reinterpret_cast<const sockaddr_in6*>(a)->sin6_port));
        return p == relay_peers.end() ? nullptr : &p->second;
    }

    CustomPeer* custom_peer(const sockaddr* a) {
        if (!custom_address(a)) return nullptr;
        auto p = custom_peers.find(ntohs(reinterpret_cast<const sockaddr_in6*>(a)->sin6_port));
        return p == custom_peers.end() ? nullptr : &p->second;
    }

    // Keep labels used by any live, handshaking or draining QUIC path. Pending
    // stateless responses and reordered packets can also refer to a label.
    void reclaim_labels() {
        auto retain = [&](const sockaddr_storage& addr) {
            if (auto peer = relay_peer(reinterpret_cast<const sockaddr*>(&addr))) peer->retained = true;
            if (auto peer = custom_peer(reinterpret_cast<const sockaddr*>(&addr))) peer->retained = true;
        };
        auto retain_packets = [&](picoquic_stateless_packet_t* packets) {
            for (auto p = packets; p; p = p->next_packet) retain(p->addr_to);
        };
        retain_packets(engine->pending_stateless_packet);
        for (auto c = picoquic_get_first_cnx(engine.get()); c; c = picoquic_get_next_cnx(c)) {
            retain_packets(c->first_sooner);
            for (int i = 0; i < c->nb_paths; ++i)
                for (auto t = c->path[i]->first_tuple; t; t = t->next_tuple) retain(t->peer_addr);
        }
        for (auto it = relay_peers.begin(); it != relay_peers.end();) {
            if (it->second.retained) {
                it->second.retained = false;
                ++it;
            } else {
                relay_ports.erase(it->second.id.bytes);
                it = relay_peers.erase(it);
            }
        }
        for (auto it = custom_peers.begin(); it != custom_peers.end();) {
            if (it->second.retained) {
                it->second.retained = false;
                ++it;
            } else {
                custom_ports.erase(it->second.address);
                it = custom_peers.erase(it);
            }
        }
    }

    uint16_t allocate_port() {
        uint16_t key;
        do {
            key = next_port;
            next_port = key == UINT16_MAX ? 10240 : uint16_t(key + 1);
        } while (picoquic_check_port_blocked(key) || relay_peers.contains(key) || custom_peers.contains(key));
        return key;
    }

    std::optional<NetAddr> label(const CustomAddr& address) {
        auto port = transports.find(address.id);
        if (port == transports.end() || address == port->second->local || address.data.size() > 65535)
            return std::nullopt;
        auto known = custom_ports.find(address);
        if (known != custom_ports.end()) return NetAddr({"fd69:726f:6801::", known->second});
        if (custom_peers.size() >= 4096) reclaim_labels();
        if (custom_peers.size() >= 4096) return std::nullopt;
        auto key = allocate_port();
        custom_peers.emplace(key, CustomPeer{address, port->second.get()});
        custom_ports[address] = key;
        return NetAddr({"fd69:726f:6801::", key});
    }

    std::optional<NetAddr> label(const EndpointId& id, const std::string& url) {
        auto known = relay_ports.find(id.bytes);
        if (known != relay_ports.end()) {
            relay_peers.at(known->second).url = url;
            return NetAddr({"fd69:726f:6800::", known->second});
        }
        constexpr size_t limit = 4096;
        if (relay_peers.size() >= limit) reclaim_labels();
        if (relay_peers.size() >= limit) return std::nullopt;
        // Synthetic relay addresses pass through the same inbound port
        // checks as UDP addresses. Never assign a reserved source port.
        auto key = allocate_port();
        relay_peers[key] = {id, url};
        relay_ports[id.bytes] = key;
        return NetAddr({"fd69:726f:6800::", key});
    }

    std::optional<Address> observed() const {
        for (auto& link : links) {
            if (auto q = link->discovery()) {
                if (auto a = q->observed()) return a;
            }
        }
        return std::nullopt;
    }

    std::vector<Address> advertised() const {
        auto result = candidates;
        for (auto& link : links) {
            if (auto q = link->discovery()) {
                auto addr = q->observed();
                if (addr && std::find(result.begin(), result.end(), *addr) == result.end())
                    result.insert(result.begin(), *addr);
            }
        }
        if (interfaces) {
            auto& local = result.empty() && interfaces->regular.empty() ? interfaces->loopback : interfaces->regular;
            for (auto& addr : local) {
                if (result.size() >= Traversal::limit) break;
                if (std::find(result.begin(), result.end(), addr) == result.end()) result.push_back(addr);
            }
        }
        return result;
    }

    EndpointAddr address() const {
        EndpointAddr result;
        result.id = identity.id;
        if (!relay_only) result.addresses = advertised();
        for (auto& [id, port] : transports) result.custom.push_back(port->local);
        for (auto& link : links)
            if (link->online()) result.relays.push_back(link->url());
        return result;
    }

    std::vector<Path> paths(const State& state) {
        auto c = state.conn;
        std::vector<Path> paths;
        for (int i = 0; i < c->nb_paths; ++i) {
            auto p = c->path[i];
            if (p->path_is_demoted || p->is_abandon_requested || !p->first_tuple->challenge_verified) continue;
            Path info{p->unique_path_id, {}, {}, !p->path_is_backup && p->nb_retransmit < 2,
                      p->smoothed_rtt, p->bytes_sent, p->received, {}, p->cwin, p->bytes_in_transit, p->total_bytes_lost};
            info.spurious_retransmissions = p->nb_spurious;
            info.max_reorder_gap = p->max_reorder_gap;
            auto peer = reinterpret_cast<sockaddr*>(&p->first_tuple->peer_addr);
            if (auto route = relay_peer(peer))
                info.relay = state.relay.empty() ? route->url : state.relay;
            else if (auto route = custom_peer(peer)) {
                info.custom = route->address;
                info.local_custom = route->port->local;
            } else {
                info.remote = NetAddr::decode(peer);
                info.local = NetAddr::decode(reinterpret_cast<sockaddr*>(&p->first_tuple->local_addr));
            }
            paths.push_back(info);
        }
        return paths;
    }

    std::vector<RelayStatus> relay_status() const {
        std::vector<RelayStatus> result;
        for (auto& link : links) result.push_back(link->status());
        return result;
    }

    void observe(bool force = false) {
        if (!observers.active() && !force) return;
        observers.update(address(), relay_status());
        for (auto& [c, s] : sessions) {
            if (s->ready && !s->closed)
                observers.update(s->notification(EventKind::path_opened), paths(*s));
        }
    }

    EventStream watch(size_t capacity, uint64_t filter = 0) {
        ensure_open();
        auto queue = std::make_shared<Subscription>(capacity, timeout, filter);
        observe(true);
        if (!filter) {
            Event event{EventKind::address_changed};
            event.address = observers.address;
            queue->send(event);
            for (auto& relay : observers.relays) {
                Event status{EventKind::relay_status};
                status.relay = relay;
                queue->send(status);
            }
        }
        for (auto& [c, s] : sessions) {
            if (!s->ready || s->closed || (filter && s->serial != filter)) continue;
            queue->send(s->notification(EventKind::connected));
            for (auto& path : observers.paths.at(s->serial)) {
                auto event = s->notification(EventKind::path_opened);
                event.path = path;
                queue->send(event);
            }
        }
        observers.readers.push_back(queue);
        return EventStream(std::move(queue));
    }

    void configure_discovery(std::optional<DiscoveryConfig> config) {
        std::lock_guard guard(shutdown_mutex);
        Lock lock(mutex);
        ensure_open();
        auto retired = std::move(publisher);
        directory = std::move(config);
        lock.unlock();
        retired.reset();
        lock.lock();
        if (directory && directory->publish != PublishMode::disabled) {
            publisher = std::make_unique<Publisher>(identity, *directory);
            publisher->update({address(), user_data});
        }
    }

    void receive_udp(UdpPort& port, uint8_t* buf) {
        auto& local = port.local;
        for (unsigned i = 0; i < 64; ++i) {
            NetAddr from;
            size_t segment;
            auto n = port.receive(from, buf, 65536, segment);
            if (n < 0 && (errno == EAGAIN || errno == EINTR)) break;
            if (n < 0) io_error("recvmsg");
            if (!n || synthetic(from.ptr()) || relay_only) continue;
            auto t = picoquic_current_time();
            if (size_t(n) > segment) ++metrics.udp_batches_received;
            i += (size_t(n) - 1) / segment;
            for (size_t off = 0; off < size_t(n); off += segment) {
                auto count = std::min(size_t(n) - off, segment);
                bool handled = false;
                for (auto& link : links) {
                    auto q = link->discovery();
                    if (q && q->receive(from, local, buf + off, count)) { handled = true; break; }
                }
                if (handled) continue;
                metrics.udp_bytes_received += count;
                picoquic_incoming_packet(engine.get(), buf + off, count, from.ptr(), local.ptr(), 0, 0, t);
            }
        }
    }

    void peer_gone(const EndpointId& peer, const std::string& url) {
        for (auto& [c, s] : sessions) {
            if (s->closed || s->relay != url || s->auth.expected != peer) continue;
            if (auto other = alternative(*s, url)) s->relay = other->url();
        }
    }

    void receive() {
        uint8_t buf[65536];
        for (auto& port : sockets.ports) {
            receiving = port.get();
            receive_udp(*receiving, buf);
        }
        receiving = nullptr;
        for (auto& [id, port] : transports) {
            for (unsigned i = 0; i < 64; ++i) {
                auto packet = port->receive();
                if (!packet) break;
                if (i == 63) wake();
                auto from = label(packet->peer);
                if (!from) continue;
                metrics.custom_bytes_received += packet->data.size();
                auto bytes = reinterpret_cast<uint8_t*>(packet->data.data());
                picoquic_incoming_packet(engine.get(), bytes, packet->data.size(), from->ptr(),
                                         custom_local.ptr(), 0, 0, picoquic_current_time());
            }
        }
        for (auto& link : links) {
            const auto& url = link->url();
            for (unsigned i = 0; i < 64; ++i) {
                EndpointId peer;
                size_t n;
                if (!link->receive(peer, buf, n)) break;
                if (i == 63) wake();
                if (!n) {
                    peer_gone(peer, url);
                    continue;
                }
                auto from = label(peer, url);
                if (!from) continue;
                metrics.relay_bytes_received += n;
                picoquic_cnx_t* c = nullptr;
                auto t = picoquic_current_time();
                picoquic_incoming_packet_ex(engine.get(), buf, n, from->ptr(), relay_local.ptr(), 0, 0, &c, t);
                if (c) {
                    auto s = state(c);
                    auto& choices = s->relay_choices;
                    if ((s->relay.empty() || c->latest_receive_time == t) &&
                        (s->ready ? s->auth.peer == peer : s->auth.expected && *s->auth.expected == peer) &&
                        (choices.empty() || std::find(choices.begin(), choices.end(), url) != choices.end()))
                        s->relay = url;
                }
            }
        }
    }

    void flush() {
        for (unsigned i = 0; i < 64; ++i) {
            uint8_t buf[32768];
            NetAddr from, to;
            picoquic_cnx_t* c = nullptr;
            int index = 0;
            size_t n = 0, segment = 0;
            auto capacity = batching ? sizeof(buf) : PICOQUIC_MAX_PACKET_SIZE;
            int rc = picoquic_prepare_next_packet_ex(engine.get(), picoquic_current_time(), buf, capacity,
                &n, &to.storage, &from.storage, &index, nullptr, &c, batching ? &segment : nullptr);
            if (rc || !n) return;
            if (!segment) segment = n;
            i += (n - 1) / segment;
            if (synthetic(to.ptr())) {
                if (auto peer = custom_peer(to.ptr())) {
                    for (size_t off = 0; off < n; off += segment) {
                        auto count = std::min(segment, n - off);
                        if (peer->port->send(peer->address, {reinterpret_cast<const char*>(buf + off), count}))
                            metrics.custom_bytes_queued += count;
                    }
                    continue;
                }
                if (auto peer = relay_peer(to.ptr())) {
                    auto link = find_link(peer->url);
                    if (auto it = sessions.find(c); it != sessions.end()) {
                        auto& s = *it->second;
                        if (!s.relay.empty()) link = find_link(s.relay);
                        if (!link || !link->online()) link = alternative(s);
                        if (link) s.relay = link->url();
                    }
                    if (!link) continue;
                    for (size_t off = 0; off < n; off += segment) {
                        auto count = std::min(segment, n - off);
                        if (link->send(peer->id, buf + off, count)) metrics.relay_bytes_queued += count;
                    }
                }
                continue;
            }
            auto port = sockets.find(to.storage.ss_family, from.ptr());
            if (!port) continue;
            auto err = port->send(to, buf, n, segment, metrics);
            if (c && c->client_mode && c->cnx_state < picoquic_state_ready) {
                auto it = sessions.find(c);
                if (it != sessions.end()) {
                    auto& s = *it->second;
                    if (!err) s.sent_packet = true;
                    // Only retry immediately when no handshake packet left this socket.
                    if (!s.sent_packet && (err == ENETUNREACH || err == EHOSTUNREACH ||
                        err == ENETDOWN || err == EADDRNOTAVAIL || err == EAFNOSUPPORT))
                        s.route_error = err;
                }
            }
            if (err && err != EAGAIN && c)
                picoquic_notify_destination_unreachable(c, picoquic_current_time(), to.ptr(),
                                                         from.ptr(), index, err);
        }
        wake();
    }

    int open_custom(State& s, const CustomAddr& remote, uint64_t t) {
        if (!s.client || !s.conn->is_multipath_enabled) return -1;
        auto to = label(remote);
        if (!to) return -1;
        for (int i = 0; i < s.conn->nb_paths; ++i) {
            auto p = s.conn->path[i];
            if (!p->path_is_demoted && !p->is_abandon_requested &&
                to->matches(reinterpret_cast<sockaddr*>(&p->first_tuple->peer_addr))) return 0;
        }
        auto rc = picoquic_probe_new_path(s.conn, to->ptr(), custom_local.ptr(), t);
        if (!rc) picoquic_reinsert_by_wake_time(s.conn->quic, s.conn, t);
        return rc;
    }

    uint64_t try_custom(State& s, uint64_t t) {
        if (s.custom_choices.empty() || !s.conn->is_multipath_enabled) return UINT64_MAX;
        if (t < s.custom_at) return s.custom_at;
        auto rc = open_custom(s, s.custom_choices.front(), t);
        if (rc != PICOQUIC_ERROR_PATH_CID_BLOCKED && rc != PICOQUIC_ERROR_PATH_ID_BLOCKED)
            s.custom_choices.pop_front();
        s.custom_at = t + (rc ? 250000 : 50000);
        return s.custom_choices.empty() ? UINT64_MAX : s.custom_at;
    }

    uint64_t open_backup(State& s, uint64_t t) {
        if (!s.client || !s.conn->is_multipath_enabled || s.relay_choices.empty()) return UINT64_MAX;
        for (int i = 0; i < s.conn->nb_paths; ++i) {
            auto p = s.conn->path[i];
            if (!p->path_is_demoted && relay_address(reinterpret_cast<sockaddr*>(&p->first_tuple->peer_addr)))
                return UINT64_MAX;
        }
        if (t < s.backup_at) return s.backup_at;
        if (auto link = alternative(s)) {
            s.relay = link->url();
            auto target = label(s.auth.peer, s.relay);
            if (!target) return t + 1000000;
            int rc = picoquic_probe_new_path(s.conn, target->ptr(), relay_local.ptr(), t);
            if (!rc) picoquic_reinsert_by_wake_time(s.conn->quic, s.conn, t);
            s.backup_at = t + (rc ? 250000 : 5000000);
            return s.backup_at;
        }
        return UINT64_MAX;
    }

    void run() {
        std::vector<pollfd> fds{{wake_read.value, POLLIN, 0}, {-1, POLLIN, 0}};
        try {
            for (;;) {
                Lock lock(mutex);
                char tokens[256];
                while (::read(wake_read.value, tokens, sizeof(tokens)) > 0) {}
                uint64_t next_probe = UINT64_MAX;
                if (!stopping) receive();
                if (!stopping && !closing) {
                    if ((fds[1].revents & (POLLIN | POLLERR | POLLHUP)) && monitor.changed() && !refresh_at)
                        refresh_at = picoquic_current_time() + 100000;
                    if (refresh_at) {
                        if (picoquic_current_time() >= refresh_at) network_change();
                        else next_probe = refresh_at;
                    }
                    for (auto& link : links) {
                        if (auto q = link->discovery()) {
                            auto port = sockets.find(q->family());
                            if (!port) continue;
                            auto t = picoquic_current_time();
                            auto old = q->observed();
                            next_probe = std::min(next_probe, q->drive(t, port->fd.value, port->local));
                            auto mapped = q->observed();
                            if (old && mapped && old != mapped) {
                                for (auto& [c, s] : sessions) {
                                    if (s->ready && !s->closed && relay_online(*s))
                                        s->traversal.mapping_changed(*port, t);
                                }
                            }
                        }
                    }
                    if (publisher) publisher->update({address(), user_data});
                    auto routes = advertised();
                    for (auto& [c, s] : sessions) {
                        if (!s->ready || s->closed) continue;
                        auto t = picoquic_current_time();
                        next_probe = std::min(next_probe, open_backup(*s, t));
                        next_probe = std::min(next_probe, try_custom(*s, t));
                        bool online = relay_online(*s);
                        next_probe = std::min(next_probe, s->traversal.drive(routes, t, online));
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
                if (!observers.readers.empty()) observe();
                changed.notify_all();
                if (stopping) return;
                fds[1].fd = monitor.fd.value;
                while (fds.size() < sockets.ports.size() + 2)
                    fds.push_back({sockets.ports[fds.size() - 2]->fd.value, POLLIN, 0});
                auto t = picoquic_current_time();
                auto delay = picoquic_get_next_wake_delay(engine.get(), t, 1000000);
                if (next_probe < t + uint64_t(delay)) delay = next_probe > t ? int64_t(next_probe - t) : 0;
                lock.unlock();
                if (poll(fds.data(), fds.size(), int((delay + 999) / 1000)) < 0 && errno != EINTR) io_error("poll");
            }
        } catch (const std::exception& e) {
            std::lock_guard guard(mutex);
            failure = e.what();
            begin_close();
            for (auto& [c, s] : sessions) {
                if (!s->closed) {
                    s->closed = true;
                    s->error = failure;
                    s->reason = failure;
                }
                report_closed(*s);
            }
            observers.close();
            for (auto& [id, port] : transports) port->close();
            changed.notify_all();
        }
    }

    void network_change() {
        if (interfaces) interfaces = local_addresses(sockets).value_or(LocalAddresses{});
        ++metrics.network_changes;
        observers.send(Event{EventKind::network_changed});
        refresh_at = 0;
        for (auto& [c, s] : sessions)
            if (s->ready && !s->closed) s->traversal.network_change();
        for (auto& link : links) {
            link->probe();
            if (auto q = link->discovery()) q->refresh();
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

    void close(uint64_t code, std::string_view reason = {}) {
        validate_close(code, reason);
        std::lock_guard guard(socket->mutex);
        if (state->closed) return;
        state->close(code, reason);
        socket->report_closed(*state);
        socket->wake();
        socket->changed.notify_all();
    }

    ~Session() { close(0); }

    void update_credit() {
        auto c = state->conn;
        c->local_parameters.initial_max_streams_bidi = state->limits.max_bi_streams;
        c->local_parameters.initial_max_streams_uni = state->limits.max_uni_streams;
        c->local_parameters.initial_max_data = state->limits.receive_window;
        picoquic_reinsert_by_wake_time(c->quic, c, picoquic_current_time());
        socket->wake();
    }

    uint64_t open(Lock& lock, bool uni) {
        auto until = socket->deadline();
        uint64_t id;
        for (;;) {
            state->check();
            auto c = state->conn;
            id = picoquic_get_next_local_stream_id(c, uni);
            if (id / 4 < (uni ? c->max_streams_unidir_remote : c->max_streams_bidir_remote)) break;
            socket->wait(lock, until);
        }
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

namespace {

Connection authorize(Connection c, const detail::Hooks& hooks) {
    for (auto& hook : hooks) {
        if (!hook->after_handshake) continue;
        try {
            if (auto rejection = hook->after_handshake(c)) {
                c.close(rejection->code, rejection->reason);
                throw Rejected(*rejection);
            }
        } catch (...) {
            if (!c.is_closed()) c.close(1, "endpoint hook failed");
            throw;
        }
    }
    return c;
}

}

Endpoint::Endpoint(Address bind, std::optional<Seed> seed)
    : socket_(std::make_shared<detail::Socket>(std::move(bind), seed)) {}

Endpoint::Endpoint(std::shared_ptr<detail::Socket> socket) : socket_(std::move(socket)) {}

EndpointConfig EndpointConfig::n0() {
    EndpointConfig config;
    config.bind_addresses.push_back({"::", 0});
    config.discover_local_addresses = true;
    for (auto region : {"use1-1", "usw1-1", "euc1-1", "aps1-1"}) {
        RelayConfig relay;
        relay.url = std::string("https://") + region + ".relay.n0.iroh.link/";
        relay.quic_port = 7842;
        config.relays.push_back(std::move(relay));
    }
    config.discovery = DiscoveryConfig{Pkarr{}, PublishMode::relay_only};
    return config;
}

Endpoint Endpoint::bind(const EndpointConfig& config, std::optional<Seed> seed) {
    if (config.bind_addresses.empty()) throw Error("no UDP bind addresses");
    Endpoint ep(config.bind_addresses.front(), seed);
    ep.set_timeout(config.timeout_ms);
    ep.set_transport_config(config.transport);
    for (size_t i = 1; i < config.bind_addresses.size(); ++i)
        ep.bind_addr(config.bind_addresses[i]);
    if (config.discover_local_addresses) ep.set_local_address_discovery(true);
    if (!config.alpns.empty()) ep.listen(config.alpns);
    if (!config.relays.empty()) {
        std::lock_guard guard(ep.socket_->mutex);
        ep.socket_->configure_relays(config.relays, true, false);
    }
    if (config.discovery) ep.set_discovery(*config.discovery);
    return ep;
}

Endpoint Endpoint::custom_only(std::optional<Seed> seed) {
    return Endpoint(std::make_shared<detail::Socket>(std::nullopt, seed));
}

CustomTransport Endpoint::add_custom_transport(CustomAddr local) {
    std::lock_guard guard(socket_->mutex);
    socket_->ensure_open();
    if (local.data.size() > 65535) throw Error("custom address too long");
    if (socket_->transports.contains(local.id)) throw Error("duplicate custom transport ID");
    auto port = std::make_shared<detail::CustomPort>(std::move(local), socket_->timeout, socket_->wake_write.value);
    socket_->transports.emplace(port->local.id, port);
    socket_->wake();
    return CustomTransport(std::move(port));
}

void Endpoint::close(uint64_t code, std::string_view reason) { socket_->close(code, reason); }

std::shared_future<void> Endpoint::closed() const { return socket_->ending.future; }

void Endpoint::wait_closed() const {
    detail::Lock lock(socket_->mutex);
    auto timeout = detail::Millis(socket_->timeout);
    lock.unlock();
    if (closed().wait_for(timeout) == std::future_status::timeout) throw Timeout("Iroh operation timed out");
}

WeakEndpointHandle Endpoint::weak_handle() const { return WeakEndpointHandle(socket_); }

std::optional<Endpoint> WeakEndpointHandle::upgrade() const {
    if (auto socket = socket_.lock()) return Endpoint(std::move(socket));
    return std::nullopt;
}

bool Endpoint::is_closed() const {
    std::lock_guard guard(socket_->mutex);
    return socket_->closing;
}

EndpointId Endpoint::id() const { return socket_->identity.id; }
Address Endpoint::local_addr() const {
    std::lock_guard guard(socket_->mutex);
    if (socket_->sockets.ports.empty()) throw Error("no bound UDP socket");
    return socket_->sockets.ports.front()->bound;
}

Address Endpoint::bind_addr(Address address) {
    std::lock_guard guard(socket_->mutex);
    socket_->ensure_open();
    auto bound = socket_->add_bind(address);
    socket_->wake();
    return bound;
}

std::vector<Address> Endpoint::bound_sockets() const {
    std::lock_guard guard(socket_->mutex);
    std::vector<Address> all;
    for (auto& port : socket_->sockets.ports) all.push_back(port->bound);
    return all;
}

void Endpoint::set_local_address_discovery(bool enabled) {
    std::lock_guard guard(socket_->mutex);
    socket_->ensure_open();
    if (enabled) {
        auto result = detail::local_addresses(socket_->sockets);
        if (!result) throw Error("could not enumerate local addresses");
        socket_->interfaces = std::move(result);
    } else {
        socket_->interfaces.reset();
    }
    socket_->wake();
}

void Endpoint::set_transport_config(const TransportConfig& config) {
    std::lock_guard guard(socket_->mutex);
    socket_->configure_transport(config);
}

TransportConfig Endpoint::transport_config() const {
    std::lock_guard guard(socket_->mutex);
    return socket_->limits;
}

void Endpoint::set_udp_batching(bool enabled) {
    std::lock_guard guard(socket_->mutex);
    socket_->ensure_open();
    socket_->batching = enabled;
    for (auto& port : socket_->sockets.ports) port->batching(enabled);
}

EndpointAddr Endpoint::addr() const {
    std::lock_guard guard(socket_->mutex);
    return socket_->address();
}

EndpointMetrics Endpoint::metrics() const {
    std::lock_guard guard(socket_->mutex);
    return socket_->metrics;
}

std::vector<RemoteInfo> Endpoint::remote_info(std::optional<EndpointId> peer) const {
    std::lock_guard guard(socket_->mutex);
    std::vector<RemoteInfo> result;
    for (auto& [c, s] : socket_->sessions) {
        if (!s->ready || s->closed || (peer && *peer != s->auth.peer)) continue;
        result.push_back({s->serial, s->auth.peer, !s->client, s->alpn, s->stats(), socket_->paths(*s)});
    }
    return result;
}

std::vector<RelayStatus> Endpoint::home_relay_status() const {
    std::lock_guard guard(socket_->mutex);
    return socket_->relay_status();
}

NetReport Endpoint::net_report() const {
    NetReport report;
    report.relays = home_relay_status();
    uint64_t best = UINT64_MAX;
    for (auto& relay : report.relays) {
        if (!relay.online) continue;
        auto latency = relay.udp_rtt_us ? relay.udp_rtt_us : relay.relay_rtt_us;
        if (latency && *latency < best) {
            best = *latency;
            report.preferred_relay = relay.url;
        }
        if (!relay.observed) continue;
        bool v6 = relay.observed->ip.contains(':');
        auto& addr = v6 ? report.global_v6 : report.global_v4;
        auto& varies = v6 ? report.mapping_varies_by_dest_ipv6 : report.mapping_varies_by_dest_ipv4;
        if (addr) varies = varies.value_or(false) || *addr != *relay.observed;
        else addr = relay.observed;
    }
    return report;
}

void Endpoint::wait_online() const {
    detail::Lock lock(socket_->mutex);
    auto until = socket_->deadline();
    for (;;) {
        socket_->ensure_open();
        if (socket_->links.empty()) return;
        for (auto& link : socket_->links)
            if (link->online()) return;
        socket_->wait(lock, until);
    }
}

EventStream Endpoint::watch(size_t capacity) const {
    std::lock_guard guard(socket_->mutex);
    return socket_->watch(capacity);
}

void Endpoint::use_relay(const std::string& url, const std::string& ca_bundle) {
    use_relay(RelayConfig{url, ca_bundle});
}

void Endpoint::use_relay(const RelayConfig& config) {
    if (config.quic_port) throw Error("QAD requires automatic relay mode");
    std::lock_guard guard(socket_->mutex);
    socket_->configure_relays({config}, false);
}

void Endpoint::set_relays(const std::vector<RelayConfig>& relays) {
    std::lock_guard guard(socket_->mutex);
    socket_->configure_relays(relays, !relays.empty());
}

std::optional<RelayConfig> Endpoint::insert_relay(RelayConfig config) {
    config.url = detail::relay_url(config.url);
    std::unique_ptr<detail::RelayLink> retired;
    auto& sock = *socket_;
    std::lock_guard guard(sock.mutex);
    sock.ensure_open();
    auto it = std::find_if(sock.links.begin(), sock.links.end(), [&](auto& l) { return l->url() == config.url; });
    if (it != sock.links.end() && (*it)->config() == config) return config;
    auto next = std::make_unique<detail::RelayLink>(sock.identity, std::move(config), sock.wake_write.value, sock.timeout);
    if (it == sock.links.end()) {
        sock.links.push_back(std::move(next));
    } else {
        retired = std::exchange(*it, std::move(next));
    }
    if (!sock.relay_only && !sock.automatic) sock.set_automatic(true);
    sock.wake();
    if (retired) return retired->config();
    return std::nullopt;
}

std::optional<RelayConfig> Endpoint::remove_relay(const std::string& url) {
    auto canonical = detail::relay_url(url);
    std::unique_ptr<detail::RelayLink> retired;
    auto& sock = *socket_;
    std::lock_guard guard(sock.mutex);
    sock.ensure_open();
    auto it = std::find_if(sock.links.begin(), sock.links.end(), [&](auto& l) { return l->url() == canonical; });
    if (it == sock.links.end()) return std::nullopt;
    retired = std::move(*it);
    sock.links.erase(it);
    for (auto& [c, s] : sock.sessions) {
        if (s->closed || s->relay != canonical) continue;
        if (auto next = sock.alternative(*s)) s->relay = next->url();
    }
    sock.wake();
    return retired->config();
}

std::optional<Address> Endpoint::observed_addr() const {
    std::lock_guard guard(socket_->mutex);
    return socket_->observed();
}

bool Endpoint::network_monitoring() const {
    std::lock_guard guard(socket_->mutex);
    return socket_->monitor.fd.value >= 0;
}

void Endpoint::network_change() {
    std::lock_guard guard(socket_->mutex);
    socket_->ensure_open();
    socket_->network_change();
    socket_->wake();
}

void Endpoint::set_external_addresses(const std::vector<Address>& addresses) {
    std::lock_guard guard(socket_->mutex);
    socket_->ensure_open();
    std::vector<Address> candidates;
    for (auto& port : socket_->sockets.ports)
        if (!port->wildcard()) candidates.push_back(port->bound);
    for (auto& addr : addresses) {
        auto canonical = socket_->external_address(addr);
        if (std::find(candidates.begin(), candidates.end(), canonical) == candidates.end())
            candidates.push_back(canonical);
    }
    if (candidates.size() > detail::Traversal::limit) throw Error("too many external addresses");
    socket_->candidates = std::move(candidates);
    socket_->wake();
}

bool Endpoint::add_external_addr(const Address& address) {
    std::lock_guard guard(socket_->mutex);
    socket_->ensure_open();
    auto addr = socket_->external_address(address);
    auto& candidates = socket_->candidates;
    if (std::find(candidates.begin(), candidates.end(), addr) != candidates.end()) return false;
    if (candidates.size() >= detail::Traversal::limit) throw Error("too many external addresses");
    candidates.push_back(std::move(addr));
    socket_->wake();
    return true;
}

bool Endpoint::remove_external_addr(const Address& address) {
    std::lock_guard guard(socket_->mutex);
    socket_->ensure_open();
    auto addr = socket_->external_address(address);
    for (auto& port : socket_->sockets.ports) if (port->bound == addr) return false;
    if (!std::erase(socket_->candidates, addr)) return false;
    socket_->wake();
    return true;
}

void Endpoint::publish(const Pkarr& service, const EndpointAddr& advertised, uint32_t ttl) const {
    publish_info(service, {advertised}, ttl);
}

void Endpoint::publish_info(const Pkarr& service, const EndpointInfo& advertised, uint32_t ttl) const {
    {
        std::lock_guard guard(socket_->mutex);
        socket_->ensure_open();
    }
    detail::publish(service, socket_->identity, advertised, ttl);
}

void Endpoint::set_user_data_for_address_lookup(std::optional<std::string> user_data) {
    if (user_data) detail::validate_user_data(*user_data);
    std::lock_guard guard(socket_->mutex);
    socket_->ensure_open();
    socket_->user_data = std::move(user_data);
    socket_->wake();
}

void Endpoint::set_discovery(DiscoveryConfig config) {
    if (config.dns) {
        if (!config.dns->timeout_ms || !config.dns->server.port) throw Error("invalid DNS service");
        detail::NetAddr server(config.dns->server);
    }
    if ((!config.dns || config.publish != PublishMode::disabled) &&
        (!config.pkarr || !config.pkarr->timeout_ms)) throw Error("invalid Pkarr service");
    if (config.publish != PublishMode::disabled && (!config.ttl || !config.republish_ms))
        throw Error("invalid publishing interval");
    socket_->configure_discovery(std::move(config));
}

void Endpoint::clear_discovery() { socket_->configure_discovery(std::nullopt); }

PublishStatus Endpoint::publish_status() const {
    std::lock_guard guard(socket_->mutex);
    return socket_->publisher ? socket_->publisher->status() : PublishStatus{};
}

EndpointAddr Endpoint::resolve(EndpointId remote) const {
    return resolve_info(remote).address;
}

EndpointInfo Endpoint::resolve_info(EndpointId remote) const {
    detail::Lock lock(socket_->mutex);
    socket_->ensure_open();
    if (!socket_->directory) throw Error("no address lookup service configured");
    auto config = *socket_->directory;
    lock.unlock();
    if (config.dns) return config.dns->resolve_info(remote);
    return config.pkarr->resolve_info(remote);
}

void Endpoint::use_direct() {
    std::lock_guard guard(socket_->mutex);
    socket_->configure_relays({}, false);
}

void Endpoint::set_timeout(uint32_t milliseconds) {
    if (!milliseconds) throw Error("timeout must be positive");
    std::lock_guard guard(socket_->mutex);
    socket_->ensure_open();
    socket_->timeout = milliseconds;
}

void Endpoint::listen(const std::vector<std::string>& alpns, std::optional<EndpointId> peer) {
    std::lock_guard guard(socket_->mutex);
    socket_->listen(alpns, peer);
}

void Endpoint::add_hooks(EndpointHooks hooks) {
    if (!hooks.before_connect && !hooks.after_handshake) throw Error("empty endpoint hooks");
    auto added = std::make_shared<EndpointHooks>(std::move(hooks));
    std::lock_guard guard(socket_->mutex);
    socket_->ensure_open();
    socket_->hooks.push_back(std::move(added));
}

void Endpoint::clear_hooks() {
    detail::Hooks retired;
    std::lock_guard guard(socket_->mutex);
    retired.swap(socket_->hooks);
}

void Endpoint::set_require_retry(bool enabled) {
    std::lock_guard guard(socket_->mutex);
    socket_->ensure_open();
    picoquic_set_cookie_mode(socket_->engine.get(), enabled ? 1 : 0);
}

void Endpoint::set_incoming_policy(IncomingPolicy policy) {
    for (auto action : {policy.ip, policy.relay, policy.custom})
        if (action < IncomingAction::accept || action > IncomingAction::ignore) throw Error("invalid admission action");
    std::lock_guard guard(socket_->mutex);
    socket_->ensure_open();
    socket_->admission = policy;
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
    auto until = sock.deadline();
    for (;;) {
        sock.ensure_open();
        if (sock.protocols.empty()) throw Error("call listen before accepting connections");
        if (!sock.pending.empty()) break;
        sock.wait(lock, until);
    }
    auto s = sock.pending.front();
    sock.pending.pop_front();
    s->check();
    if ((sock.pin && s->auth.peer != *sock.pin) ||
        std::find(sock.protocols.begin(), sock.protocols.end(), s->alpn) == sock.protocols.end()) {
        s->close(1, {});
        sock.report_closed(*s);
        sock.wake();
        throw Error("pending peer no longer matches the listener");
    }
    auto hooks = sock.hooks;
    auto session = std::make_shared<detail::Session>(socket_, s);
    lock.unlock();
    return authorize(Connection(std::move(session)), hooks);
}

std::vector<CipherSuite> Endpoint::supported_cipher_suites() { return detail::supported_ciphers(); }

void Endpoint::set_cipher_suites(const std::vector<CipherSuite>& order) {
    std::lock_guard guard(socket_->mutex);
    socket_->ensure_open();
    if (!socket_->sessions.empty()) throw Error("endpoint already in use");
    detail::configure_ciphers(socket_->engine.get(), order);
    socket_->tickets.clear();
}

void Endpoint::set_key_exchange(KeyExchange policy) {
    int group;
    switch (policy) {
    case KeyExchange::prefer_hybrid: group = 0; break;
    case KeyExchange::hybrid_only: group = PTLS_GROUP_X25519MLKEM768; break;
    case KeyExchange::x25519_only: group = PTLS_GROUP_X25519; break;
    default: throw Error("unknown key exchange policy");
    }
    std::lock_guard guard(socket_->mutex);
    socket_->ensure_open();
    if (!socket_->sessions.empty()) throw Error("endpoint already in use");
    if (picoquic_set_key_exchange(socket_->engine.get(), group)) throw Error("unsupported key exchange");
    socket_->tickets.clear();
}

void Endpoint::set_max_tls_tickets(size_t count) {
    std::lock_guard guard(socket_->mutex);
    socket_->ensure_open();
    socket_->tickets.max_received = count;
    socket_->tickets.prune();
}

void Endpoint::set_accept_0rtt(bool enabled) {
    std::lock_guard guard(socket_->mutex);
    socket_->ensure_open();
    picoquic_set_accept_0rtt(socket_->engine.get(), enabled);
}

void Endpoint::clear_sessions() {
    std::lock_guard guard(socket_->mutex);
    socket_->tickets.clear();
}

Connection Endpoint::connect(EndpointId remote, std::string_view alpn) {
    return connect(EndpointAddr{remote, {}, {}}, alpn);
}

Connection Endpoint::connect(const EndpointAddr& remote, std::string_view alpn) {
    return connect_with_opts(remote, alpn, {});
}

Connection Endpoint::connect_with_opts(EndpointId remote, std::string_view alpn, const ConnectOptions& options) {
    return connect_with_opts(EndpointAddr{remote, {}, {}}, alpn, options);
}

Connection Endpoint::connect_with_opts(const EndpointAddr& remote, std::string_view alpn, const ConnectOptions& options) {
    bool queued = false;
    return dial(remote, alpn, std::nullopt, queued, options);
}

std::pair<Connection, Stream> Endpoint::connect_0rtt(const EndpointAddr& remote, std::string_view alpn,
                                                    std::string_view request) {
    bool queued = false;
    auto c = dial(remote, alpn, request, queued);
    if (queued) {
        std::lock_guard guard(socket_->mutex);
        return {c, Stream(c.session_, 0)};
    }
    auto stream = c.open_bi();
    stream.write_all(request);
    stream.finish();
    return {c, stream};
}

Connection Endpoint::dial(const EndpointAddr& requested, std::string_view alpn,
                          std::optional<std::string_view> request, bool& queued, const ConnectOptions& options) {
    detail::validate_alpn(alpn);
    std::vector<std::string> offers{std::string(alpn)};
    for (auto& name : options.additional_alpns) {
        detail::validate_alpn(name);
        if (std::find(offers.begin(), offers.end(), name) == offers.end()) offers.push_back(name);
        if (offers.size() > PICOQUIC_ALPN_NUMBER_MAX) throw Error("too many ALPNs");
    }
    auto controller = options.transport_config ? detail::Socket::controller(*options.transport_config) : nullptr;
    if (requested.id == id()) throw Error("cannot connect to self");
    auto& sock = *socket_;
    detail::Lock lock(sock.mutex);
    sock.ensure_open();
    // Snapshot hook order and run user code outside the transport lock.
    auto hooks = sock.hooks;
    bool allow_early = true;
    if (!hooks.empty()) {
        lock.unlock();
        for (auto& hook : hooks) {
            if (hook->after_handshake) allow_early = false;
            if (hook->before_connect) {
                for (auto& name : offers) {
                    if (auto rejection = hook->before_connect(requested, name)) {
                        detail::validate_close(rejection->code, rejection->reason);
                        throw Rejected(*rejection);
                    }
                }
            }
        }
        lock.lock();
        sock.ensure_open();
    }
    auto deadline = sock.deadline();
    auto directory = sock.directory;
    auto attempt = [&](const EndpointAddr& remote, bool refresh) -> std::shared_ptr<detail::Session> {
        struct Target {
            detail::NetAddr addr;
            std::optional<std::string> relay;
            detail::UdpPort* port = nullptr;
            const CustomAddr* custom = nullptr;
        };
        std::vector<Target> targets;
        if (!sock.relay_only) {
            for (auto& a : remote.addresses) {
                if (!a.port) continue;
                detail::NetAddr target(a);
                if (detail::synthetic(target.ptr())) continue;
                for (auto& port : sock.sockets.ports)
                    if (port->local.storage.ss_family == target.storage.ss_family)
                        targets.push_back({target, std::nullopt, port.get()});
            }
        }
        for (auto& a : remote.custom) {
            auto it = sock.transports.find(a.id);
            if (it != sock.transports.end() && it->second->local != a && a.data.size() <= 65535)
                targets.push_back({{}, std::nullopt, nullptr, &a});
        }
        std::vector<std::string> choices;
        for (auto& url : remote.relays) {
            try { choices.push_back(detail::relay_url(url)); }
            catch (const Error&) {}
        }
        auto direct_targets = targets.size();
        std::optional<std::string> offline;
        for (auto& link : sock.links) {
            if (sock.relay_only) choices.push_back(link->url());
            else if (std::find(choices.begin(), choices.end(), link->url()) == choices.end()) continue;
            if (link->online()) targets.push_back({{}, link->url()});
            else if (!offline) offline = link->url();
        }
        // Registration can finish while a direct address is being tried.
        bool pending = offline && targets.size() == direct_targets;
        if (pending) targets.push_back({{}, offline});
        if (targets.empty() && !refresh) throw Error("no compatible direct address or trusted relay or custom transport");
        auto remaining = targets.size() + size_t(refresh);
        for (auto& target : targets) {
            auto start = detail::Clock::now();
            if (start >= deadline) throw Timeout("dial timed out");
            auto until = start + (deadline - start) / int64_t(remaining--);
            if (remaining) until = std::min(until, start + detail::Millis(750));
            if (target.relay) {
                if (pending) {
                    auto ready = [&] {
                        sock.ensure_open();
                        for (auto& link : sock.links) {
                            if (link->online() && std::find(choices.begin(), choices.end(), link->url()) != choices.end()) {
                                target.relay = link->url();
                                return true;
                            }
                        }
                        return false;
                    };
                    if (!sock.changed.wait_until(lock, until, ready)) continue;
                }
                auto route = sock.label(remote.id, *target.relay);
                if (!route) throw Error("too many active relay peers");
                target.addr = *route;
            } else if (target.custom) {
                auto route = sock.label(*target.custom);
                if (!route) throw Error("cannot route to custom transport peer");
                target.addr = *route;
            }
            auto c = picoquic_create_cnx(sock.engine.get(), picoquic_null_connection_id, picoquic_null_connection_id,
                                        target.addr.ptr(), picoquic_current_time(), 1, nullptr, nullptr, 1);
            if (!c) throw Error("cannot allocate QUIC connection");
            auto s = sock.state(c);
            s->auth.expected = remote.id;
            if (target.relay) s->relay = *target.relay;
            s->relay_choices = choices;
            for (auto& option : targets) {
                if (option.custom && option.custom != target.custom)
                    s->custom_choices.push_back(*option.custom);
                if (s->custom_choices.size() >= 4) break;
            }
            s->offers = offers;
            s->traversal.policy = options.path_policy;
            if (options.transport_config) {
                s->limits = *options.transport_config;
                auto tp = sock.parameters(s->limits);
                picoquic_set_transport_parameters(c, &tp);
                if (c->congestion_alg != controller) picoquic_set_congestion_algorithm(c, controller);
            }
            auto local = target.relay ? sock.relay_local.ptr() :
                         target.custom ? sock.custom_local.ptr() : target.port->local.ptr();
            picoquic_set_local_addr(c, local);
            std::shared_ptr<detail::Session> session;
            try {
                queued = false;
                bool early = allow_early && request && request->size() <= s->limits.stream_window;
                // A resumption ticket is bound to a single ALPN.
                if (offers.size() == 1) s->auth.resume(c, offers.front(), early);
                if (picoquic_start_client_cnx(c)) throw Error("cannot initiate TLS handshake");
                if (early && picoquic_is_0rtt_available(c) && c->max_streams_bidir_remote &&
                    request->size() <= c->remote_parameters.initial_max_stream_data_bidi_remote &&
                    request->size() <= c->maxdata_remote) {
                    auto data = reinterpret_cast<const uint8_t*>(request->data());
                    if (picoquic_add_to_stream_with_ctx(c, 0, data, request->size(), 1, s.get())) throw Error("early data queue failed");
                    auto flow = std::make_shared<detail::Flow>();
                    flow->finished = true;
                    s->flows[0] = std::move(flow);
                    queued = true;
                }
                sock.wake();
                while (!s->ready && !s->route_error) {
                    s->check();
                    sock.wait(lock, until);
                }
                s->check();
                if (s->route_error) {
                    picoquic_delete_cnx(c);
                    if (remaining) continue;
                    throw Error(std::string("unreachable Iroh destination: ") + strerror(s->route_error));
                }
                session = std::make_shared<detail::Session>(socket_, s);
            } catch (const Timeout&) {
                if (s->conn) picoquic_delete_cnx(s->conn);
                if (!remaining) throw;
                continue;
            } catch (...) {
                if (s->conn && !s->closed) picoquic_close(s->conn, 1);
                sock.wake();
                throw;
            }
            return session;
        }
        return {};
    };

    // Try a usable ticket locally first. Only missing routes, timeouts and
    // unreachable addresses can fall through to lookup. TLS errors propagate.
    std::shared_ptr<detail::Session> result;
    if (!directory || !requested.addresses.empty() || !requested.relays.empty() || !requested.custom.empty())
        result = attempt(requested, directory && directory->refresh_on_failure);
    if (!result && directory) {
        auto left = std::chrono::duration_cast<detail::Millis>(deadline - detail::Clock::now()).count();
        if (left <= 0) throw Timeout("dial timed out");
        auto& timeout = directory->dns ? directory->dns->timeout_ms : directory->pkarr->timeout_ms;
        timeout = std::min(timeout, uint32_t(left));
        lock.unlock();
        auto addr = directory->dns ? directory->dns->resolve(requested.id) : directory->pkarr->resolve(requested.id);
        lock.lock();
        sock.ensure_open();
        result = attempt(addr, false);
    }
    if (!result) throw Timeout("dial timed out");
    lock.unlock();
    return authorize(Connection(std::move(result)), hooks);
}

Connection::Connection(std::shared_ptr<detail::Session> session) : session_(std::move(session)) {}
uint64_t Connection::id() const { return session_->state->serial; }

ConnectionStats Connection::stats() const {
    std::lock_guard guard(session_->socket->mutex);
    return session_->state->stats();
}

EventStream Connection::watch(size_t capacity) const {
    std::lock_guard guard(session_->socket->mutex);
    session_->state->check();
    return session_->socket->watch(capacity, id());
}

EndpointId Connection::remote_id() const { return session_->state->auth.peer; }
bool Connection::incoming() const { return !session_->state->client; }
std::string Connection::alpn() const { return session_->state->alpn; }
bool Connection::hybrid_key_exchange() const { return session_->state->hybrid; }
CipherSuite Connection::cipher_suite() const { return session_->state->cipher; }
void Connection::export_keying_material(std::span<uint8_t> output, std::string_view label,
                                        std::string_view context) const {
    if (label.empty() || label.size() > 249 || label.contains('\0')) throw Error("invalid TLS exporter label");
    std::lock_guard guard(session_->socket->mutex);
    auto& s = *session_->state;
    s.check();
    auto tls = detail::tls_handle(s.conn);
    if (output.size() > 255 * ptls_get_cipher(tls)->hash->digest_size)
        throw Error("TLS exporter output too long");
    if (output.empty()) return;
    auto input = ptls_iovec_init(context.data(), context.size());
    if (ptls_export_secret(tls, output.data(), output.size(), std::string(label).c_str(), input, 0))
        throw Error("TLS exporter failed");
}

bool Connection::resumed() const { return session_->state->resumed; }
bool Connection::early_data_accepted() const { return session_->state->early_data; }

bool Connection::multipath() const {
    std::lock_guard guard(session_->socket->mutex);
    session_->state->check();
    return session_->state->conn->is_multipath_enabled;
}

std::vector<Path> Connection::paths() const {
    auto& sock = *session_->socket;
    std::lock_guard guard(sock.mutex);
    session_->state->check();
    return sock.paths(*session_->state);
}

void Connection::set_path_policy(PathPolicy policy) {
    auto& sock = *session_->socket;
    std::lock_guard guard(sock.mutex);
    auto& s = *session_->state;
    s.check();
    s.traversal.policy = policy;
    s.traversal.preferred.reset();
    s.traversal.fastest.reset();
    s.traversal.prefer_direct(picoquic_current_time(), sock.relay_online(s));
    sock.wake();
}

void Connection::prefer_path(uint64_t id) {
    auto& sock = *session_->socket;
    std::lock_guard guard(sock.mutex);
    auto& s = *session_->state;
    s.check_path(id);
    s.traversal.preferred = id;
    s.traversal.prefer_direct(picoquic_current_time(), sock.relay_online(s));
    sock.wake();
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

void Connection::open_path(const Address& remote, std::optional<Address> local) {
    auto& sock = *session_->socket;
    detail::Lock lock(sock.mutex);
    auto& s = *session_->state;
    auto until = sock.deadline();
    detail::UdpPort* source = nullptr;
    if (local) {
        detail::NetAddr addr(*local);
        source = sock.sockets.find(addr.storage.ss_family, addr.ptr());
        if (!source) throw Error("local address is not bound");
    }
    for (;;) {
        s.check();
        int rc = s.traversal.open(remote, source);
        if (rc == 0) {
            sock.wake();
            return;
        }
        if (rc != PICOQUIC_ERROR_PATH_CID_BLOCKED && rc != PICOQUIC_ERROR_PATH_ID_BLOCKED)
            throw Error("cannot open QUIC path");
        sock.wait(lock, until);
    }
}

void Connection::open_path(const CustomAddr& remote) {
    auto& sock = *session_->socket;
    detail::Lock lock(sock.mutex);
    auto& s = *session_->state;
    auto until = sock.deadline();
    for (;;) {
        s.check();
        auto rc = sock.open_custom(s, remote, picoquic_current_time());
        if (!rc) {
            sock.wake();
            return;
        }
        if (rc != PICOQUIC_ERROR_PATH_CID_BLOCKED && rc != PICOQUIC_ERROR_PATH_ID_BLOCKED)
            throw Error("cannot open custom QUIC path");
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

TransportConfig Connection::transport_config() const {
    std::lock_guard guard(session_->socket->mutex);
    return session_->state->limits;
}

void Connection::set_max_concurrent_bi_streams(uint32_t count) {
    std::lock_guard guard(session_->socket->mutex);
    session_->state->check();
    session_->state->limits.max_bi_streams = count;
    session_->update_credit();
}

void Connection::set_max_concurrent_uni_streams(uint32_t count) {
    std::lock_guard guard(session_->socket->mutex);
    session_->state->check();
    session_->state->limits.max_uni_streams = count;
    session_->update_credit();
}

void Connection::set_receive_window(size_t bytes) {
    std::lock_guard guard(session_->socket->mutex);
    auto& s = *session_->state;
    s.check();
    if (bytes < s.limits.stream_window || bytes > (1ULL << 40)) throw Error("invalid receive window");
    s.limits.receive_window = bytes;
    session_->update_credit();
}

Stream Connection::open_bi() {
    detail::Lock lock(session_->socket->mutex);
    return Stream(session_, session_->open(lock, false));
}
Stream Connection::open_uni() {
    detail::Lock lock(session_->socket->mutex);
    return Stream(session_, session_->open(lock, true));
}
Stream Connection::accept_bi() {
    detail::Lock lock(session_->socket->mutex);
    return Stream(session_, session_->accept(lock, false));
}
Stream Connection::accept_uni() {
    detail::Lock lock(session_->socket->mutex);
    return Stream(session_, session_->accept(lock, true));
}

std::optional<size_t> Connection::max_datagram_size() const {
    std::lock_guard guard(session_->socket->mutex);
    return session_->state->max_datagram_size();
}

size_t Connection::datagram_send_buffer_space() const {
    std::lock_guard guard(session_->socket->mutex);
    auto& s = *session_->state;
    if (!s.max_datagram_size()) return 0;
    auto space = s.datagram_space();
    auto header = sizeof(picoquic_misc_frame_header_t) + 3;
    return space > header ? space - header : 0;
}

void Connection::send_datagram(std::string_view data) {
    std::lock_guard guard(session_->socket->mutex);
    auto& s = *session_->state;
    s.validate_datagram(data.size());
    auto space = s.datagram_space();
    s.queue_datagram(data, space);
    session_->socket->wake();
}

void Connection::send_datagram_wait(std::string_view data) {
    auto& sock = *session_->socket;
    detail::Lock lock(sock.mutex);
    auto& s = *session_->state;
    auto until = sock.deadline();
    for (;;) {
        s.validate_datagram(data.size());
        auto space = s.datagram_space();
        if (space >= s.cost(data.size())) {
            s.queue_datagram(data, space);
            sock.wake();
            return;
        }
        sock.wait(lock, until);
    }
}

size_t Connection::send_many_datagrams(const std::vector<std::string>& data) {
    if (data.empty()) return 0;
    std::lock_guard guard(session_->socket->mutex);
    auto& s = *session_->state;
    for (auto& item : data) s.validate_datagram(item.size());
    auto space = s.datagram_space();
    for (auto& item : data) s.queue_datagram(item, space);
    session_->socket->wake();
    return data.size();
}

std::string Connection::read_datagram() {
    auto& sock = *session_->socket;
    detail::Lock lock(sock.mutex);
    auto until = sock.deadline();
    auto& s = *session_->state;
    if (!s.limits.datagrams) throw Error("datagrams disabled");
    while (s.datagrams.empty()) {
        s.check();
        sock.wait(lock, until);
    }
    auto data = std::move(s.datagrams.front());
    s.datagrams.pop_front();
    return data;
}

std::vector<std::string> Connection::read_many_datagrams(size_t max_count) {
    std::vector<std::string> result;
    if (!max_count) return result;
    auto& sock = *session_->socket;
    detail::Lock lock(sock.mutex);
    auto until = sock.deadline();
    auto& s = *session_->state;
    if (!s.limits.datagrams) throw Error("datagrams disabled");
    while (s.datagrams.empty()) {
        s.check();
        sock.wait(lock, until);
    }
    result.reserve(std::min(max_count, s.datagrams.size()));
    while (!s.datagrams.empty() && result.size() < max_count) {
        result.push_back(std::move(s.datagrams.front()));
        s.datagrams.pop_front();
    }
    return result;
}

void Connection::wait_closed() {
    auto& sock = *session_->socket;
    detail::Lock lock(sock.mutex);
    auto until = sock.deadline();
    while (!session_->state->closed) sock.wait(lock, until);
}

std::shared_future<CloseInfo> Connection::closed() const {
    std::lock_guard guard(session_->socket->mutex);
    auto& s = *session_->state;
    if (!s.ending) {
        s.ending.emplace();
        if (s.closed) s.ending->promise.set_value({s.code, s.reason, s.stats()});
    }
    return s.ending->future;
}

WeakConnectionHandle Connection::weak_handle() const { return WeakConnectionHandle(session_); }

std::optional<Connection> WeakConnectionHandle::upgrade() const {
    if (auto session = session_.lock()) return Connection(std::move(session));
    return std::nullopt;
}

std::optional<std::shared_future<CloseInfo>> WeakConnectionHandle::closed() const {
    if (auto connection = upgrade()) return connection->closed();
    return std::nullopt;
}

bool Connection::is_closed() const {
    std::lock_guard guard(session_->socket->mutex);
    return session_->state->closed;
}

uint64_t Connection::close_code() const {
    std::lock_guard guard(session_->socket->mutex);
    return session_->state->code;
}

std::string Connection::close_reason() const {
    std::lock_guard guard(session_->socket->mutex);
    return session_->state->reason;
}

void Connection::close(uint64_t code, std::string_view reason) { session_->close(code, reason); }

Stream::Stream(std::shared_ptr<detail::Session> session, int64_t id)
    : session_(std::move(session)), flow_(session_->state->flows.at(id)), id_(id) {
    flow_->accepted = true;
    session_->state->retire(id, *flow_);
}

void Stream::set_affinity(StreamAffinity value) {
    auto& sock = *session_->socket;
    std::lock_guard guard(sock.mutex);
    auto& s = *session_->state;
    auto stream = s.sending_stream(id_);
    bool sticky = value.mode == StreamAffinity::Mode::sticky;
    if (sticky) s.check_path(value.path);
    if (picoquic_set_stream_path_affinity(s.conn, id_, sticky ? value.path : UINT64_MAX))
        throw Error("cannot set stream affinity");
    stream->n0_sticky = sticky;
    stream->n0_blocked = value.mode == StreamAffinity::Mode::block;
    flow_->affinity = value;
    picoquic_reinsert_by_wake_time(s.conn->quic, s.conn, picoquic_current_time());
    sock.wake();
}

StreamAffinity Stream::affinity() const {
    std::lock_guard guard(session_->socket->mutex);
    return flow_->affinity;
}

void Stream::set_priority(uint8_t value) {
    auto& sock = *session_->socket;
    std::lock_guard guard(sock.mutex);
    auto& s = *session_->state;
    s.sending_stream(id_);
    if (picoquic_set_stream_priority(s.conn, id_, value)) throw Error("cannot set stream priority");
    flow_->priority = value;
    sock.wake();
}

uint8_t Stream::priority() const {
    std::lock_guard guard(session_->socket->mutex);
    return flow_->priority;
}

void Stream::write_all(std::string_view data) {
    auto& sock = *session_->socket;
    detail::Lock lock(sock.mutex);
    auto& s = *session_->state;
    if ((id_ & 2) && !s.local(id_)) throw Error("receive-only stream");
    auto until = sock.deadline();
    do {
        s.check();
        if (flow_->stopped) throw StreamStopped(*flow_->stopped);
        if (flow_->finished) throw Error("stream is not writable");
        auto capacity = s.send_capacity(id_);
        if (!capacity && !data.empty()) {
            sock.wait(lock, until);
            continue;
        }
        size_t len = std::min<size_t>({65536, capacity, data.size()});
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
    if (flow_->stopped) throw StreamStopped(*flow_->stopped);
    if (flow_->finished || picoquic_add_to_stream_with_ctx(s.conn, id_, nullptr, 0, 1, &s))
        throw Error("stream is not writable");
    flow_->finished = true;
    s.retire(id_, *flow_);
    session_->socket->wake();
}

void Stream::wait_sent() {
    auto& sock = *session_->socket;
    detail::Lock lock(sock.mutex);
    auto& s = *session_->state;
    auto until = sock.deadline();
    for (;;) {
        if (flow_->stopped) throw StreamStopped(*flow_->stopped);
        if (flow_->cancelled || !flow_->finished) throw Error("finish the stream before waiting for delivery");
        if (flow_->released) return;
        s.check();
        auto stream = picoquic_find_stream(s.conn, id_);
        if (!stream || (stream->fin_sent && picoquic_check_sack_list(&stream->sack_list, 0, stream->sent_offset))) return;
        sock.wait(lock, until);
    }
}

void Stream::reset(uint64_t code) {
    detail::validate_code(code);
    std::lock_guard guard(session_->socket->mutex);
    auto& s = *session_->state;
    s.check();
    if ((id_ & 2) && !s.local(id_)) throw Error("receive-only stream");
    if (picoquic_reset_stream(s.conn, id_, code)) throw Error("cannot reset stream");
    flow_->finished = flow_->cancelled = true;
    s.retire(id_, *flow_);
    session_->socket->wake();
}

void Stream::stop(uint64_t code) {
    detail::validate_code(code);
    std::lock_guard guard(session_->socket->mutex);
    auto& s = *session_->state;
    s.check();
    if ((id_ & 2) && s.local(id_)) throw Error("send-only stream");
    if (picoquic_stop_sending(s.conn, id_, code)) throw Error("cannot stop stream");
    if (flow_->finished && !flow_->cancelled && !flow_->stopped)
        picoquic_set_app_stream_ctx(s.conn, id_, &s);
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
    while (!f.available() && !f.fin && !f.reset) {
        s.check();
        sock.wait(lock, until);
    }
    if (f.reset) throw StreamReset(*f.reset);
    auto data = f.received.substr(f.offset, max_bytes);
    f.offset += data.size();
    f.credit += data.size();
    if (f.offset == f.received.size() || f.offset >= s.limits.stream_window / 4) {
        f.received.erase(0, f.offset);
        f.offset = 0;
    }
    if (!f.fin && !s.closed && f.credit >= s.limits.stream_window / 4) {
        if (!picoquic_open_flow_control(s.conn, id_, s.limits.stream_window - f.available())) f.credit = 0;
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
