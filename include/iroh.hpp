#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace iroh {

struct Error : std::runtime_error { using std::runtime_error::runtime_error; };
struct Timeout : Error { using Error::Error; };
struct Closed : Error { using Error::Error; };
struct StreamReset : Error {
    explicit StreamReset(uint64_t value) : Error("stream reset by peer"), code(value) {}
    uint64_t code;
};
struct StreamStopped : Error {
    explicit StreamStopped(uint64_t value) : Error("peer stopped reading"), code(value) {}
    uint64_t code;
};

using Seed = std::array<uint8_t, 32>;

struct EndpointId {
    std::array<uint8_t, 32> bytes{};
    std::string hex() const;
    std::string z32() const;
    static EndpointId parse(std::string_view text);
    bool operator==(const EndpointId&) const = default;
};

struct Address {
    std::string ip;
    uint16_t port = 0;
    bool operator==(const Address&) const = default;
};

struct CustomAddr {
    uint64_t id;
    std::string data;
    std::string text() const;
    static CustomAddr parse(std::string_view text);
    std::string bytes() const;
    static CustomAddr from_bytes(std::string_view bytes);
    bool operator==(const CustomAddr&) const = default;
    bool operator<(const CustomAddr& other) const;
};

struct RelayConfig {
    std::string url;
    std::string ca_bundle = "/etc/ssl/certs/ca-certificates.crt";
    uint16_t quic_port = 0;
    std::string auth_token{};
    std::optional<Address> http_proxy{};
    bool operator==(const RelayConfig&) const = default;
};

struct Path {
    uint64_t id;
    Address remote;
    std::string relay;
    bool selected;
    uint64_t rtt_us;
    uint64_t bytes_sent;
    uint64_t bytes_received;
    Address local{};
    uint64_t congestion_window = 0;
    uint64_t bytes_in_flight = 0;
    uint64_t bytes_lost = 0;
    std::optional<CustomAddr> custom{};
    std::optional<CustomAddr> local_custom{};
    uint64_t spurious_retransmissions = 0;
    uint64_t max_reorder_gap = 0;
    bool is_relay() const { return !relay.empty(); }
    bool is_custom() const { return custom.has_value(); }
    bool is_ip() const { return !is_custom() && !is_relay(); }
};

struct EndpointAddr {
    EndpointId id;
    std::vector<Address> addresses;
    std::vector<std::string> relays;
    std::vector<CustomAddr> custom{};
    bool operator==(const EndpointAddr&) const = default;
    std::string ticket() const;
    static EndpointAddr parse(std::string_view ticket);
};

struct EndpointInfo {
    EndpointAddr address;
    std::optional<std::string> user_data{};
    bool operator==(const EndpointInfo&) const = default;
};

namespace detail {
struct Socket;
struct Session;
struct Flow;
struct Subscription;
struct CustomPort;
}

struct CustomPacket {
    CustomAddr peer;
    std::string data;
};

struct CustomTransportStats {
    uint64_t incoming_dropped = 0, outgoing_dropped = 0;
};

class CustomTransport {
public:
    CustomAddr local_addr() const;
    CustomPacket take_packet();
    std::optional<CustomPacket> try_take_packet();
    bool deliver(const CustomAddr& source, std::string_view packet);
    CustomTransportStats stats() const;

private:
    friend class Endpoint;
    explicit CustomTransport(std::shared_ptr<detail::CustomPort> port);
    std::shared_ptr<detail::CustomPort> port_;
};

struct ConnectionStats {
    uint64_t packets_sent = 0, packets_received = 0, retransmissions = 0;
    uint64_t stream_bytes_sent = 0, stream_bytes_received = 0;
    uint64_t datagrams_queued = 0, datagrams_received = 0, datagrams_dropped = 0;
    uint64_t datagrams_evicted = 0;
};

struct EndpointMetrics {
    uint64_t incoming = 0, outgoing = 0, closed = 0, handshake_failures = 0;
    uint64_t udp_bytes_sent = 0, udp_bytes_received = 0;
    uint64_t udp_batches_sent = 0, udp_batches_received = 0;
    uint64_t relay_bytes_queued = 0, relay_bytes_received = 0;
    uint64_t custom_bytes_queued = 0, custom_bytes_received = 0;
    uint64_t network_changes = 0;
    uint64_t incoming_retried = 0, incoming_refused = 0, incoming_ignored = 0;
};

struct RemoteInfo {
    uint64_t connection_id;
    EndpointId remote_id;
    bool incoming;
    std::string alpn;
    ConnectionStats stats;
    std::vector<Path> paths;
};

struct RelayStatus {
    std::string url;
    bool online;
    uint64_t registrations;
    std::string last_error;
    std::optional<Address> observed{};
    std::optional<uint64_t> udp_rtt_us{};
    std::optional<uint64_t> relay_rtt_us{};
    bool operator==(const RelayStatus&) const = default;
};

struct NetReport {
    std::vector<RelayStatus> relays;
    std::optional<Address> global_v4, global_v6;
    std::optional<std::string> preferred_relay;
    std::optional<bool> mapping_varies_by_dest_ipv4, mapping_varies_by_dest_ipv6;
    bool has_udp() const { return global_v4 || global_v6; }
};

enum class EventKind {
    connected, closed, path_opened, path_changed, path_closed,
    address_changed, relay_status, network_changed
};

struct Event {
    EventKind kind;
    EndpointId remote_id{};
    bool incoming = false;
    uint64_t connection_id = 0;
    std::string alpn{};
    uint64_t code = 0;
    std::string reason{};
    std::optional<Path> path{};
    std::optional<ConnectionStats> stats{};
    std::optional<RelayStatus> relay{};
    std::optional<EndpointAddr> address{};
};

class EventStream {
public:
    Event next();
    std::optional<Event> try_next();
    uint64_t dropped() const;

private:
    friend struct detail::Socket;
    explicit EventStream(std::shared_ptr<detail::Subscription> queue);
    std::shared_ptr<detail::Subscription> queue_;
};

enum class PathPolicy { prefer_direct, lowest_rtt, round_robin };

enum class CongestionControl { new_reno, cubic, bbr };

struct TransportConfig {
    size_t stream_window = 1250000;
    size_t send_window = 10000000;
    size_t receive_window = 10000000;
    size_t datagram_send_buffer = 1024 * 1024;
    size_t datagram_receive_queue = 128;
    uint32_t max_bi_streams = 100;
    uint32_t max_uni_streams = 100;
    uint32_t idle_timeout_ms = 30000;
    uint32_t keep_alive_ms = 5000;
    CongestionControl congestion_control = CongestionControl::cubic;
    bool multipath = true;
    bool datagrams = true;
    bool operator==(const TransportConfig&) const = default;
};

enum class KeyExchange { prefer_hybrid, hybrid_only, x25519_only };

enum class CipherSuite : uint16_t {
    aes128_gcm_sha256 = 0x1301, aes256_gcm_sha384 = 0x1302, chacha20_poly1305_sha256 = 0x1303
};

struct ConnectOptions {
    std::vector<std::string> additional_alpns{};
    std::optional<TransportConfig> transport_config{};
    PathPolicy path_policy = PathPolicy::prefer_direct;
};

struct StreamAffinity {
    enum class Mode { any, sticky, block };
    Mode mode = Mode::any;
    uint64_t path = 0;
    static StreamAffinity any() { return {}; }
    static StreamAffinity sticky(uint64_t id) { return {Mode::sticky, id}; }
    static StreamAffinity block() { return {Mode::block, 0}; }
    bool operator==(const StreamAffinity&) const = default;
};

class Stream {
public:
    int64_t id() const { return id_; }
    void set_affinity(StreamAffinity value);
    StreamAffinity affinity() const;
    void set_priority(uint8_t value);
    uint8_t priority() const;
    void write_all(std::string_view data);
    void finish();
    void wait_sent();
    void reset(uint64_t code = 0);
    void stop(uint64_t code = 0);
    // An empty read means the peer sent FIN.
    std::string read(size_t max_bytes = 65536);
    std::string read_to_end(size_t limit);
    std::future<void> write_all_async(std::string data);
    std::future<void> wait_sent_async();
    std::future<std::string> read_async(size_t max_bytes = 65536);
    std::future<std::string> read_to_end_async(size_t limit);

private:
    friend class Connection;
    friend class Endpoint;
    Stream(std::shared_ptr<detail::Session> session, int64_t id);
    std::shared_ptr<detail::Session> session_;
    std::shared_ptr<detail::Flow> flow_;
    int64_t id_;
};

struct CloseInfo {
    uint64_t code;
    std::string reason;
    ConnectionStats stats;
};

class WeakConnectionHandle;
class WeakEndpointHandle;

class Connection {
public:
    uint64_t id() const;
    ConnectionStats stats() const;
    EventStream watch(size_t capacity = 256) const;
    EndpointId remote_id() const;
    bool incoming() const;
    std::string alpn() const;
    bool hybrid_key_exchange() const;
    CipherSuite cipher_suite() const;
    void export_keying_material(std::span<uint8_t> output, std::string_view label,
                                std::string_view context = {}) const;
    bool resumed() const;
    bool early_data_accepted() const;
    bool multipath() const;
    TransportConfig transport_config() const;
    void set_max_concurrent_bi_streams(uint32_t count);
    void set_max_concurrent_uni_streams(uint32_t count);
    void set_receive_window(size_t bytes);
    std::vector<Path> paths() const;
    void set_path_policy(PathPolicy policy);
    void prefer_path(uint64_t id);
    void wait_direct();
    void open_path(const Address& remote, std::optional<Address> local = std::nullopt);
    void open_path(const CustomAddr& remote);
    void abandon_path(uint64_t id);
    Stream open_bi();
    Stream open_uni();
    Stream accept_bi();
    Stream accept_uni();
    void send_datagram(std::string_view data);
    void send_datagram_wait(std::string_view data);
    size_t send_many_datagrams(const std::vector<std::string>& data);
    std::optional<size_t> max_datagram_size() const;
    size_t datagram_send_buffer_space() const;
    std::string read_datagram();
    std::vector<std::string> read_many_datagrams(size_t max_count);
    void wait_closed();
    std::shared_future<CloseInfo> closed() const;
    WeakConnectionHandle weak_handle() const;
    bool is_closed() const;
    uint64_t close_code() const;
    std::string close_reason() const;
    void close(uint64_t code = 0, std::string_view reason = {});
    std::future<void> wait_direct_async();
    std::future<Stream> open_bi_async();
    std::future<Stream> open_uni_async();
    std::future<Stream> accept_bi_async();
    std::future<Stream> accept_uni_async();
    std::future<std::string> read_datagram_async();
    std::future<std::vector<std::string>> read_many_datagrams_async(size_t max_count);
    std::future<void> send_datagram_wait_async(std::string data);
    std::future<void> wait_closed_async();

private:
    friend class Endpoint;
    friend class WeakConnectionHandle;
    explicit Connection(std::shared_ptr<detail::Session> session);
    std::shared_ptr<detail::Session> session_;
};

class WeakConnectionHandle {
public:
    std::optional<Connection> upgrade() const;
    std::optional<std::shared_future<CloseInfo>> closed() const;

private:
    friend class Connection;
    explicit WeakConnectionHandle(const std::shared_ptr<detail::Session>& session) : session_(session) {}
    std::weak_ptr<detail::Session> session_;
};

struct Rejection {
    uint64_t code = 1;
    std::string reason = "connection rejected";
};

struct Rejected : Error {
    explicit Rejected(const Rejection& value) : Error(value.reason), code(value.code) {}
    uint64_t code;
};

struct EndpointHooks {
    std::function<std::optional<Rejection>(const EndpointAddr&, std::string_view)> before_connect{};
    std::function<std::optional<Rejection>(const Connection&)> after_handshake{};
};

enum class IncomingAction { accept, retry, reject, ignore };

struct IncomingPolicy {
    IncomingAction ip = IncomingAction::accept;
    IncomingAction relay = IncomingAction::accept;
    IncomingAction custom = IncomingAction::accept;
    uint32_t max_pending = 64;
};

struct Pkarr {
    std::string url = "https://dns.iroh.link/pkarr";
    std::string ca_bundle = "/etc/ssl/certs/ca-certificates.crt";
    uint32_t timeout_ms = 10000;
    std::optional<Address> http_proxy{};
    EndpointAddr resolve(EndpointId id) const;
    EndpointInfo resolve_info(EndpointId id) const;
};

enum class PublishMode { disabled, relay_only, all, ip_only };

struct DnsLookup {
    Address server;
    std::string origin = "dns.iroh.link";
    uint32_t timeout_ms = 3000;
    EndpointAddr resolve(EndpointId id) const;
    EndpointInfo resolve_info(EndpointId id) const;
};

struct DiscoveryConfig {
    std::optional<Pkarr> pkarr = Pkarr{};
    PublishMode publish = PublishMode::disabled;
    uint32_t republish_ms = 300000;
    uint32_t ttl = 30;
    bool refresh_on_failure = true;
    std::optional<DnsLookup> dns{};
};

struct PublishStatus {
    uint64_t published = 0;
    uint64_t failures = 0;
    std::string last_error;
};

struct EndpointConfig {
    std::vector<Address> bind_addresses{{"0.0.0.0", 0}};
    std::vector<std::string> alpns{};
    TransportConfig transport{};
    uint32_t timeout_ms = 10000;
    bool discover_local_addresses = false;
    std::vector<RelayConfig> relays{};
    std::optional<DiscoveryConfig> discovery{};

    // Opt in to the public n0 relays and signed, relay-only publication.
    static EndpointConfig n0();
};

class Endpoint {
public:
    // The seed is the same 32 bytes used by iroh::SecretKey::from_bytes.
    explicit Endpoint(Address bind, std::optional<Seed> seed = std::nullopt);
    static Endpoint bind(const EndpointConfig& config, std::optional<Seed> seed = std::nullopt);
    static Endpoint custom_only(std::optional<Seed> seed = std::nullopt);
    CustomTransport add_custom_transport(CustomAddr local);
    EndpointId id() const;
    Address local_addr() const;
    Address bind_addr(Address address);
    std::vector<Address> bound_sockets() const;
    void set_local_address_discovery(bool enabled);
    void set_udp_batching(bool enabled);
    void set_transport_config(const TransportConfig& config);
    TransportConfig transport_config() const;
    EndpointAddr addr() const;
    EndpointMetrics metrics() const;
    std::vector<RemoteInfo> remote_info(std::optional<EndpointId> peer = std::nullopt) const;
    std::vector<RelayStatus> home_relay_status() const;
    NetReport net_report() const;
    void wait_online() const;
    EventStream watch(size_t capacity = 256) const;
    void set_timeout(uint32_t milliseconds);
    void close(uint64_t code = 0, std::string_view reason = {});
    std::shared_future<void> closed() const;
    WeakEndpointHandle weak_handle() const;
    void wait_closed() const;
    bool is_closed() const;
    // Select a specific HTTPS home relay for both accepting and dialing.
    void use_relay(const std::string& url, const std::string& ca_bundle = "/etc/ssl/certs/ca-certificates.crt");
    void use_relay(const RelayConfig& config);
    // Prefer UDP, choose among trusted relays, and exchange candidates with peers.
    void set_relays(const std::vector<RelayConfig>& relays);
    std::optional<RelayConfig> insert_relay(RelayConfig relay);
    std::optional<RelayConfig> remove_relay(const std::string& url);
    std::optional<Address> observed_addr() const;
    bool network_monitoring() const;
    void network_change();
    void set_external_addresses(const std::vector<Address>& addresses);
    bool add_external_addr(const Address& address);
    bool remove_external_addr(const Address& address);
    void use_direct();
    void publish(const Pkarr& service, const EndpointAddr& advertised, uint32_t ttl = 60) const;
    void publish_info(const Pkarr& service, const EndpointInfo& advertised, uint32_t ttl = 60) const;
    void set_user_data_for_address_lookup(std::optional<std::string> user_data);
    void set_discovery(DiscoveryConfig config);
    void clear_discovery();
    PublishStatus publish_status() const;
    EndpointAddr resolve(EndpointId remote) const;
    EndpointInfo resolve_info(EndpointId remote) const;
    Connection connect(EndpointId remote, std::string_view alpn);
    void listen(const std::vector<std::string>& alpns, std::optional<EndpointId> peer = std::nullopt);
    void add_hooks(EndpointHooks hooks);
    void clear_hooks();
    void set_require_retry(bool enabled);
    void set_incoming_policy(IncomingPolicy policy);
    Connection accept();
    static std::vector<CipherSuite> supported_cipher_suites();
    void set_cipher_suites(const std::vector<CipherSuite>& order);
    void set_key_exchange(KeyExchange policy);
    void set_max_tls_tickets(size_t count);
    void set_accept_0rtt(bool enabled);
    void clear_sessions();
    Connection connect(const EndpointAddr& remote, std::string_view alpn);
    Connection connect_with_opts(const EndpointAddr& remote, std::string_view alpn, const ConnectOptions& options);
    Connection connect_with_opts(EndpointId remote, std::string_view alpn, const ConnectOptions& options);
    // Sends a single replay-safe request on the first bidirectional stream.
    std::pair<Connection, Stream> connect_0rtt(const EndpointAddr& remote, std::string_view alpn,
                                              std::string_view replay_safe_request);
    Connection accept(std::string_view alpn, std::optional<EndpointId> peer = std::nullopt);
    std::future<EndpointAddr> resolve_async(EndpointId remote) const;
    std::future<EndpointInfo> resolve_info_async(EndpointId remote) const;
    std::future<Connection> accept_async();
    std::future<Connection> connect_async(EndpointAddr remote, std::string alpn);
    std::future<Connection> connect_async(EndpointId remote, std::string alpn);
    std::future<Connection> connect_with_opts_async(EndpointAddr remote, std::string alpn, ConnectOptions options);
    std::future<Connection> connect_with_opts_async(EndpointId remote, std::string alpn, ConnectOptions options);
    std::future<std::pair<Connection, Stream>> connect_0rtt_async(EndpointAddr remote, std::string alpn,
                                                                  std::string replay_safe_request);
    std::future<void> close_async(uint64_t code = 0, std::string reason = {});

private:
    friend class WeakEndpointHandle;
    explicit Endpoint(std::shared_ptr<detail::Socket> socket);
    Connection dial(const EndpointAddr& remote, std::string_view alpn,
                    std::optional<std::string_view> request, bool& queued, const ConnectOptions& options = {});
    std::shared_ptr<detail::Socket> socket_;
};

class WeakEndpointHandle {
public:
    std::optional<Endpoint> upgrade() const;

private:
    friend class Endpoint;
    explicit WeakEndpointHandle(const std::shared_ptr<detail::Socket>& socket) : socket_(socket) {}
    std::weak_ptr<detail::Socket> socket_;
};

struct RouterStats {
    uint64_t accepted = 0;
    uint64_t completed = 0;
    uint64_t failed = 0;
    std::string last_error;
};

class Router {
public:
    using Handler = std::function<void(Connection)>;
    explicit Router(Endpoint endpoint);
    Router(const Router&) = delete;
    Router& operator=(const Router&) = delete;
    ~Router();
    Router& accept(std::string alpn, Handler handler, std::function<void()> on_shutdown = {});
    void start(size_t workers = 8);
    Endpoint endpoint() const;
    RouterStats stats() const;
    bool is_shutdown() const;
    void shutdown();

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

}
