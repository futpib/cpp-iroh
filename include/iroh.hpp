#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <optional>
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

struct RelayConfig {
    std::string url;
    std::string ca_bundle = "/etc/ssl/certs/ca-certificates.crt";
    uint16_t quic_port = 0;
    std::string auth_token{};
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
    bool is_relay() const { return !relay.empty(); }
};

struct EndpointAddr {
    EndpointId id;
    std::vector<Address> addresses;
    std::vector<std::string> relays;
    std::string ticket() const;
    static EndpointAddr parse(std::string_view ticket);
};

namespace detail {
struct Socket;
struct Session;
struct Flow;
}

enum class PathPolicy { prefer_direct, lowest_rtt, round_robin };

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

class Connection {
public:
    EndpointId remote_id() const;
    bool incoming() const;
    std::string alpn() const;
    bool hybrid_key_exchange() const;
    bool resumed() const;
    bool early_data_accepted() const;
    bool multipath() const;
    std::vector<Path> paths() const;
    void set_path_policy(PathPolicy policy);
    void prefer_path(uint64_t id);
    void wait_direct();
    void open_path(const Address& remote, std::optional<Address> local = std::nullopt);
    void abandon_path(uint64_t id);
    Stream open_bi();
    Stream open_uni();
    Stream accept_bi();
    Stream accept_uni();
    void send_datagram(std::string_view data);
    std::string read_datagram();
    void wait_closed();
    bool is_closed() const;
    uint64_t close_code() const;
    std::string close_reason() const;
    void close(uint64_t code = 0, std::string_view reason = {});
    std::future<void> wait_direct_async();
    std::future<Stream> accept_bi_async();
    std::future<Stream> accept_uni_async();
    std::future<std::string> read_datagram_async();
    std::future<void> wait_closed_async();

private:
    friend class Endpoint;
    explicit Connection(std::shared_ptr<detail::Session> session);
    std::shared_ptr<detail::Session> session_;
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

struct Pkarr {
    std::string url = "https://dns.iroh.link/pkarr";
    std::string ca_bundle = "/etc/ssl/certs/ca-certificates.crt";
    uint32_t timeout_ms = 10000;
    EndpointAddr resolve(EndpointId id) const;
};

enum class PublishMode { disabled, relay_only, all };

struct DnsLookup {
    Address server;
    std::string origin = "dns.iroh.link";
    uint32_t timeout_ms = 3000;
    EndpointAddr resolve(EndpointId id) const;
};

struct DiscoveryConfig {
    std::optional<Pkarr> pkarr = Pkarr{};
    PublishMode publish = PublishMode::disabled;
    uint32_t republish_ms = 300000;
    uint32_t ttl = 30;
    std::optional<DnsLookup> dns{};
};

struct PublishStatus {
    uint64_t published = 0;
    uint64_t failures = 0;
    std::string last_error;
};

class Endpoint {
public:
    // The seed is the same 32 bytes used by iroh::SecretKey::from_bytes.
    explicit Endpoint(Address bind, std::optional<Seed> seed = std::nullopt);
    EndpointId id() const;
    Address local_addr() const;
    Address bind_addr(Address address);
    std::vector<Address> bound_sockets() const;
    EndpointAddr addr() const;
    void set_timeout(uint32_t milliseconds);
    void close(uint64_t code = 0, std::string_view reason = {});
    bool is_closed() const;
    // Select a specific HTTPS home relay for both accepting and dialing.
    void use_relay(const std::string& url, const std::string& ca_bundle = "/etc/ssl/certs/ca-certificates.crt");
    // Prefer UDP, choose among trusted relays, and exchange candidates with peers.
    void set_relays(const std::vector<RelayConfig>& relays);
    std::optional<Address> observed_addr() const;
    bool network_monitoring() const;
    void network_change();
    void set_external_addresses(const std::vector<Address>& addresses);
    void use_direct();
    void publish(const Pkarr& service, const EndpointAddr& advertised, uint32_t ttl = 60) const;
    void set_discovery(DiscoveryConfig config);
    void clear_discovery();
    PublishStatus publish_status() const;
    EndpointAddr resolve(EndpointId remote) const;
    Connection connect(EndpointId remote, std::string_view alpn);
    void listen(const std::vector<std::string>& alpns, std::optional<EndpointId> peer = std::nullopt);
    void add_hooks(EndpointHooks hooks);
    void clear_hooks();
    void set_require_retry(bool enabled);
    Connection accept();
    void set_accept_0rtt(bool enabled);
    void clear_sessions();
    Connection connect(const EndpointAddr& remote, std::string_view alpn);
    // Sends a single replay-safe request on the first bidirectional stream.
    std::pair<Connection, Stream> connect_0rtt(const EndpointAddr& remote, std::string_view alpn,
                                              std::string_view replay_safe_request);
    Connection accept(std::string_view alpn, std::optional<EndpointId> peer = std::nullopt);
    std::future<EndpointAddr> resolve_async(EndpointId remote) const;
    std::future<Connection> accept_async();
    std::future<Connection> connect_async(EndpointAddr remote, std::string alpn);
    std::future<Connection> connect_async(EndpointId remote, std::string alpn);
    std::future<std::pair<Connection, Stream>> connect_0rtt_async(EndpointAddr remote, std::string alpn,
                                                                  std::string replay_safe_request);
    std::future<void> close_async(uint64_t code = 0, std::string reason = {});

private:
    Connection dial(const EndpointAddr& remote, std::string_view alpn,
                    std::optional<std::string_view> request, bool& queued);
    std::shared_ptr<detail::Socket> socket_;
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
    Router& accept(std::string alpn, Handler handler);
    void start(size_t workers = 8);
    Endpoint endpoint() const;
    RouterStats stats() const;
    void shutdown();

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

}
