#include <iroh.hpp>
#include <iostream>
#include <cstdlib>
#include <mutex>
#include <sys/socket.h>
#include <thread>

using namespace std::string_view_literals;

static void check(bool ok) {
    if (!ok) throw iroh::Error("interop check failed");
}

struct CustomPair {
    iroh::Endpoint endpoint;
    int fd;
    iroh::CustomAddr peer;
    iroh::CustomTransport link;
    std::thread tx, rx;

    CustomPair(iroh::Endpoint ep, int fd, bool server)
        : endpoint(ep), fd(fd), peer{0x8100, server ? "client" : "server"},
          link(ep.add_custom_transport({0x8100, server ? "server" : "client"})),
          tx([this] { send_packets(); }), rx([this] { receive_packets(); }) {}

    void send_packets() {
        try {
            for (;;) {
                auto packet = link.take_packet();
                check(packet.peer == peer);
                if (send(fd, packet.data.data(), packet.data.size(), MSG_NOSIGNAL) < 0) return;
            }
        } catch (const iroh::Closed&) {}
    }

    void receive_packets() {
        try {
            char packet[65536];
            for (;;) {
                auto n = recv(fd, packet, sizeof(packet), 0);
                if (n <= 0) return;
                check(link.deliver(peer, {packet, size_t(n)}));
            }
        } catch (const iroh::Closed&) {}
    }

    ~CustomPair() {
        endpoint.close();
        shutdown(fd, SHUT_RDWR);
        tx.join();
        rx.join();
    }
};

static void check_transfer(iroh::Connection& c, std::optional<iroh::Path> before = std::nullopt) {
    if (std::getenv("IROH_TEST_CUSTOM_FD")) {
        auto paths = c.paths();
        check(paths.size() == 1 && paths[0].is_custom() && paths[0].selected);
        check(paths[0].bytes_sent >= 1048576 && paths[0].bytes_received >= 1048576);
        return;
    }
    if (!std::getenv("IROH_TEST_UPGRADE")) return;
    bool lost = std::getenv("IROH_TEST_LOSS");
    bool blocked = std::getenv("IROH_TEST_BLOCKED");
    if (std::getenv("IROH_TEST_AFFINITY")) {
        bool request = false, response = false;
        for (auto& path : c.paths()) {
            if (path.is_relay() && path.bytes_sent >= 1048576) request = true;
            if (!path.is_relay() && path.bytes_received >= 1048576) response = true;
        }
        check(request && response);
        std::cerr << "Request pinned to backup relay, response via direct UDP\n";
        return;
    }
    for (auto& path : c.paths()) {
        if (lost || blocked) {
            if (path.is_relay() && path.bytes_sent >= 700000 && path.bytes_received >= 700000) {
                std::cerr << "Relay carried " << path.bytes_sent << " / " << path.bytes_received << " bytes\n";
                return;
            }
            continue;
        }
        if (!path.is_relay() && path.selected && path.bytes_sent >= 1048576 && path.bytes_received >= 1048576) {
            if (before && before->id == path.id) {
                check(path.bytes_sent >= before->bytes_sent + 1048576 - 2048);
                check(path.bytes_received >= before->bytes_received + 1048576 - 2048);
            }
            std::cerr << "MiB in each direction via " << path.remote.ip << '\n';
            return;
        }
    }
    throw iroh::Error("missing expected path traffic");
}

static std::optional<iroh::Address> migrate(iroh::Connection& c, iroh::Endpoint& ep, const char* ticket) {
    auto port = std::getenv("IROH_TEST_PATH");
    bool dual = std::getenv("IROH_TEST_DUAL");
    bool rebind = std::getenv("IROH_TEST_REBIND");
    if (!port && !dual && !rebind) return std::nullopt;
    check(c.multipath());
    auto paths = c.paths();
    check(paths.size() == 1 && paths.front().local == ep.local_addr());
    auto target = paths.front().remote;
    auto local = paths.front().local;
    if (port) target.port = uint16_t(std::stoi(port));
    if (dual) {
        check(target.ip == "127.0.0.1");
        auto peer = iroh::EndpointAddr::parse(ticket);
        check(peer.addresses.size() == 2 && peer.addresses.back().ip == "::1");
        target = peer.addresses.back();
        local = ep.bind_addr({"::1", 0});
    }
    if (rebind) local = ep.bind_addr({"127.0.0.1", 0});
    c.open_path(target, local);
    for (int i = 0; i < 300; ++i) {
        for (auto& p : c.paths()) {
            if (p.remote == target && p.local == local) {
                c.abandon_path(paths.front().id);
                return local;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    throw iroh::Error("new path did not validate");
}

static void remap(iroh::Endpoint& ep, iroh::Connection& c) {
    auto initial = ep.observed_addr();
    check(initial.has_value());
    uint64_t previous = 0;
    for (int i = 0; i < 100 && !previous; ++i) {
        for (auto& path : c.paths())
            if (!path.is_relay() && path.selected && path.bytes_received >= 1024) previous = path.id;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    check(previous != 0);
    std::cout << "remap " << initial->port << std::endl;
    uint16_t port;
    if (!(std::cin >> port) || port == initial->port) throw iroh::Error("missing new NAT port");
    if (std::getenv("IROH_TEST_MONITOR")) check(ep.network_monitoring());
    else ep.network_change();
    for (int i = 0; i < 600; ++i) {
        auto current = ep.observed_addr();
        if (current && current->ip == initial->ip && current->port == port) {
            for (auto& path : c.paths()) {
                if (!path.is_relay() && path.selected && path.id != previous) {
                    std::cerr << "New direct path after NAT changed to port " << port << '\n';
                    return;
                }
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    throw iroh::Error("no direct path after NAT changed");
}

static std::string prefix(iroh::Stream& s) {
    std::string data;
    while (data.size() < 1024) {
        auto block = s.read(1024 - data.size());
        check(!block.empty());
        data += block;
    }
    return data;
}

static iroh::Path restore(iroh::Endpoint& ep, iroh::Connection& c, iroh::Stream& stream, std::string_view data) {
    uint64_t received = 0;
    bool direct = false;
    for (auto& path : c.paths()) {
        if (path.is_relay()) received = path.bytes_received;
        else if (path.selected) direct = true;
    }
    check(direct);
    std::string command;
    std::cout << "cut" << std::endl;
    check(bool(std::getline(std::cin, command)) && command == "cut");
    stream.write_all(data);
    auto echo = prefix(stream);
    check(echo == data);
    bool relay = false;
    for (auto& path : c.paths())
        if (path.is_relay() && path.bytes_received >= received + data.size()) relay = true;
    check(relay);
    std::cout << "restore" << std::endl;
    check(bool(std::getline(std::cin, command)) && command == "restore");
    ep.network_change();
    for (int i = 0; i < 500; ++i) {
        for (auto& path : c.paths())
            if (!path.is_relay() && path.selected) return path;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    throw iroh::Error("direct path did not return after UDP recovery");
}

static void echo(iroh::Connection c, iroh::Endpoint ep) {
    auto bi = c.accept_bi();
    if (std::getenv("IROH_TEST_SPLIT")) {
        auto first = prefix(bi);
        if (std::getenv("IROH_TEST_REMAP")) remap(ep, c);
        bi.write_all(first);
        if (std::getenv("IROH_TEST_RESTORE")) bi.write_all(prefix(bi));
    }
    // Progress must resume before the regular five-second keepalive.
    if (std::getenv("IROH_TEST_EARLY_LOSS")) ep.set_timeout(4000);
    auto data = bi.read_to_end(4 << 20);
    if (std::getenv("IROH_TEST_EARLY_LOSS")) ep.set_timeout(12000);
    bi.write_all(data);
    bi.finish();
    auto uni = c.accept_uni();
    auto tx = c.open_uni();
    tx.write_all(uni.read_to_end(4096));
    tx.finish();
    auto msg = c.read_datagram();
    check_transfer(c);
    c.send_datagram(msg);
    c.wait_closed();
}

static void datagrams(iroh::Connection c, bool serve) {
    if (std::getenv("IROH_TEST_NO_DATAGRAM")) {
        check(!c.max_datagram_size() && !c.multipath());
        if (serve) {
            auto s = c.accept_bi();
            s.write_all(s.read_to_end(32));
            s.finish();
        } else {
            auto s = c.open_bi();
            s.write_all("streams");
            s.finish();
            check(s.read_to_end(32) == "streams");
        }
    } else {
        check(c.max_datagram_size().value() == 1150);
        std::vector<std::string> batch{"one", std::string("x\0y", 3), "three"};
        if (!serve) check(c.send_many_datagrams(batch) == batch.size());
        size_t received = 0;
        while (received < batch.size()) {
            for (auto& item : c.read_many_datagrams(batch.size() - received))
                check(item == batch.at(received++));
        }
        if (serve) check(c.send_many_datagrams(batch) == batch.size());
    }
    if (serve) c.wait_closed();
    else c.close();
}

static void controls(iroh::Endpoint& ep, iroh::Connection c, bool serve) {
    constexpr auto reason = "test\0complete"sv;
    if (serve) {
        auto stream = c.accept_uni();
        check(stream.read(1) == "s");
        stream.stop(57);
        auto reset = c.accept_uni();
        try { reset.read(1); throw iroh::Error("missing reset"); }
        catch (const iroh::StreamReset& e) { check(e.code == 4242); }
        check(c.accept_uni().read_to_end(2) == "ok");
        c.send_datagram("done");
        c.wait_closed();
        check(c.close_code() == 65537 && c.close_reason() == reason);
    } else {
        auto stream = c.open_uni();
        try { stream.write_all(std::string(4 << 20, 's')); throw iroh::Error("missing stop"); }
        catch (const iroh::StreamStopped& e) { check(e.code == 57); }
        c.open_uni().reset(4242);
        auto next = c.open_uni();
        next.write_all("ok");
        next.finish();
        next.wait_sent();
        check(c.read_datagram() == "done");
        ep.close(65537, reason);
        check(ep.is_closed() && c.is_closed());
    }
}

static void sessions(iroh::Endpoint& ep, const char* ticket, std::string_view alpn) {
    std::optional<iroh::EndpointId> identity;
    for (int round = 0; round < 3; ++round) {
        bool reject = round == 2 && std::getenv("IROH_TEST_CLEAR");
        if (reject && !ticket) ep.clear_sessions();
        std::string msg = "request " + std::to_string(round);
        auto verify = [&](iroh::Connection& c) {
            if (!identity) {
                identity = c.remote_id();
                std::cout << "peer " << identity->hex() << std::endl;
            }
            std::cerr << "C++ round " << round << " resumed=" << c.resumed()
                      << " early=" << c.early_data_accepted() << '\n';
            check(c.remote_id() == *identity && c.alpn() == alpn && c.hybrid_key_exchange());
            check(c.resumed() == (round && !reject));
            check(c.early_data_accepted() == (round && !reject));
        };
        if (ticket) {
            auto [c, stream] = ep.connect_0rtt(iroh::EndpointAddr::parse(ticket), alpn, msg);
            verify(c);
            check(stream.read_to_end(64) == msg);
            c.close();
        } else {
            auto c = ep.accept();
            verify(c);
            auto stream = c.accept_bi();
            check(stream.read_to_end(64) == msg);
            stream.write_all(msg);
            stream.finish();
            c.wait_closed();
        }
    }
}

static void interfaces(std::string ip) {
    iroh::Endpoint ep({"0.0.0.0", 0});
    auto port = ep.local_addr().port;
    ep.bind_addr({"::", port});
    check(ep.addr().addresses.empty());
    ep.set_local_address_discovery(true);
    auto events = ep.watch();
    auto wait = [&](std::vector<iroh::Address> addresses) {
        for (;;) {
            auto event = events.next();
            if (event.address && event.address->addresses == addresses) return;
        }
    };
    auto extra = ip == "127.0.0.1" ? "::1" : "2001:db8::123";
    if (ip != "127.0.0.1") {
        wait({{ip, port}});
        std::cout << "add" << std::endl;
    }
    wait({{ip, port}, {extra, port}});
    ep.listen({"interfaces"});
    iroh::Endpoint dialer({ip, 0});
    auto c = dialer.connect(ep.addr(), "interfaces");
    auto d = ep.accept();
    c.send_datagram("wildcard");
    check(d.read_datagram() == "wildcard");
    c.close();
    d.wait_closed();
    if (ip != "127.0.0.1") {
        std::cout << "remove" << std::endl;
        wait({{ip, port}});
    }
    ep.set_local_address_discovery(false);
    check(ep.addr().addresses.empty());
}

static void binding(iroh::Connection& c, bool serve) {
    std::array<uint8_t, 32> value;
    c.export_keying_material(value, "EXPORTER-Channel-Binding");
    auto data = std::string_view(reinterpret_cast<const char*>(value.data()), value.size());
    auto stream = serve ? c.accept_bi() : c.open_bi();
    if (serve) {
        check(stream.read_to_end(32) == data);
        stream.write_all("ok");
        stream.finish();
        c.wait_closed();
    } else {
        stream.write_all(data);
        stream.finish();
        check(stream.read_to_end(2) == "ok");
        c.close();
    }
}

static iroh::CipherSuite suite(std::string_view name) {
    if (name == "aes128") return iroh::CipherSuite::aes128_gcm_sha256;
    if (name == "aes256") return iroh::CipherSuite::aes256_gcm_sha384;
    if (name == "chacha") return iroh::CipherSuite::chacha20_poly1305_sha256;
    throw iroh::Error("unknown TLS cipher");
}

int main(int argc, char** argv) {
    try {
        if (argc == 3 && argv[1] == "interfaces"sv) {
            interfaces(argv[2]);
            return 0;
        }
        if (argc == 2 && argv[1] == "ciphers"sv) {
            for (auto id : iroh::Endpoint::supported_cipher_suites())
                for (auto name : {"aes128", "aes256", "chacha"})
                    if (suite(name) == id) std::cout << name << '\n';
            return 0;
        }
        if (argc < 4) return 2;
        bool serve = argv[1] == "serve"sv;
        std::string_view alpn = std::getenv("IROH_TEST_BINARY") ? "iroh\0example\xff"sv : std::string_view(argv[2]);
        auto fd = std::getenv("IROH_TEST_CUSTOM_FD");
        bool preset = std::getenv("IROH_TEST_PRESET");
        auto ep = [&] {
            if (fd) return iroh::Endpoint::custom_only();
            if (!preset) return iroh::Endpoint({argv[3], 0});
            auto cfg = iroh::EndpointConfig::n0();
            auto url = std::getenv("IROH_TEST_RELAY");
            auto ca = std::getenv("IROH_TEST_CA");
            auto qport = std::getenv("IROH_TEST_QAD_PORT");
            check(url && ca && qport);
            cfg.relays = {{url, ca, uint16_t(std::stoi(qport))}};
            cfg.discovery.reset();
            return iroh::Endpoint::bind(cfg);
        }();
        if (std::getenv("IROH_TEST_CREDIT")) {
            auto config = ep.transport_config();
            config.max_bi_streams = config.max_uni_streams = 0;
            ep.set_transport_config(config);
        }
        if (std::getenv("IROH_TEST_NO_DATAGRAM")) {
            auto config = ep.transport_config();
            config.datagrams = config.multipath = false;
            ep.set_transport_config(config);
        }
        if (std::getenv("IROH_TEST_SENDER_LOSS")) {
            auto config = ep.transport_config();
            config.keep_alive_ms = 0;
            ep.set_transport_config(config);
        }
        if (auto cipher = std::getenv("IROH_TEST_CIPHER")) ep.set_cipher_suites({suite(cipher)});
        if (std::getenv("IROH_TEST_BINDING"))
            ep.set_key_exchange(std::getenv("IROH_TEST_CLASSICAL") ? iroh::KeyExchange::x25519_only :
                                                                     iroh::KeyExchange::hybrid_only);
        std::unique_ptr<CustomPair> adapter;
        if (fd) {
            adapter = std::make_unique<CustomPair>(ep, std::stoi(fd), serve);
            check(ep.bound_sockets().empty());
        }
        if (serve && std::getenv("IROH_TEST_DUAL")) {
            auto bound = ep.bind_addr({"::1", 0});
            check(ep.bound_sockets().size() == 2 && ep.bound_sockets().back() == bound);
        }
        ep.set_timeout(std::getenv("IROH_TEST_LOSS") ? 12000 : 8000);
        bool upgrade = std::getenv("IROH_TEST_UPGRADE");
        if (auto url = std::getenv("IROH_TEST_RELAY")) {
            auto ca = std::getenv("IROH_TEST_CA");
            if (upgrade) {
                auto qport = std::getenv("IROH_TEST_QAD_PORT");
                if (preset) ep.wait_online();
                else ep.set_relays({{url, ca, uint16_t(qport ? std::stoi(qport) : 0)}});
                if (qport) {
                    for (int i = 0; i < 300 && !ep.observed_addr(); ++i)
                        std::this_thread::sleep_for(std::chrono::milliseconds(10));
                    auto observed = ep.observed_addr();
                    if (!observed) throw iroh::Error("no observed address");
                    auto report = ep.net_report();
                    check(report.has_udp() && report.global_v4 == observed && !report.global_v6);
                    check(report.preferred_relay == url && report.relays.front().udp_rtt_us.value_or(0) > 0);
                    check(!report.mapping_varies_by_dest_ipv4.has_value());
                    std::cerr << "QAD observed " << observed->ip << ":" << observed->port << '\n';
                    if (auto wan = std::getenv("IROH_TEST_WAN")) check(observed->ip == wan);
                    if (ep.local_addr().ip == "127.0.0.1") check(*observed == ep.local_addr());
                }
            }
            else ep.use_relay(url, ca);
            check(ep.addr().addresses.empty() != upgrade);
        }
        if (std::getenv("IROH_TEST_SESSIONS")) ep.set_accept_0rtt(true);
        if (std::getenv("IROH_TEST_RETRY")) ep.set_incoming_policy({iroh::IncomingAction::retry});
        bool multi = argv[1] == "multi"sv;
        if (multi || serve) ep.listen({std::string(alpn)}, argc == 5 ?
            std::optional(iroh::EndpointId::parse(argv[4])) : std::nullopt);
        auto advertised = ep.addr();
        if (upgrade && !std::getenv("IROH_TEST_DIRECT_FIRST")) advertised.addresses.clear();
        std::cout << ep.id().hex() << ' ' << (fd ? 0 : ep.local_addr().port) << ' ' << advertised.ticket() << std::endl;
        if (std::getenv("IROH_TEST_SESSIONS")) {
            sessions(ep, serve ? nullptr : argv[4], alpn);
            return 0;
        }
        if (multi && std::getenv("IROH_TEST_ROUTER")) {
            std::mutex log;
            iroh::Router router(ep);
            router.accept(std::string(alpn), [&](iroh::Connection c) {
                {
                    std::lock_guard guard(log);
                    std::cout << "peer " << c.remote_id().hex() << std::endl;
                }
                echo(c, ep);
            });
            router.start(4);
            for (int i = 0; i < 1300 && router.stats().completed != 4; ++i) {
                if (auto stats = router.stats(); stats.failed) throw iroh::Error(stats.last_error);
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            check(router.stats().completed == 4);
            router.shutdown();
            return 0;
        }
        if (multi) {
            std::vector<iroh::Connection> all;
            for (int i = 0; i < 4; ++i) {
                all.push_back(ep.accept());
                std::cout << "peer " << all.back().remote_id().hex() << std::endl;
            }
            std::vector<std::thread> handlers;
            for (auto& c : all) handlers.emplace_back(echo, c, ep);
            for (auto& t : handlers) t.join();
            return 0;
        }
        auto c = [&] {
            if (serve) return ep.accept();
            auto peer = iroh::EndpointAddr::parse(argv[4]);
            if (std::getenv("IROH_TEST_ALPN_FALLBACK"))
                return ep.connect_with_opts(peer, "unsupported", {{std::string(alpn)}});
            return ep.connect(peer, alpn);
        }();
        std::cout << "peer " << c.remote_id().hex() << std::endl;
        check(c.alpn() == alpn);
        if (serve && std::getenv("IROH_TEST_RETRY")) check(ep.metrics().incoming_retried > 0);
        check(c.hybrid_key_exchange() != bool(std::getenv("IROH_TEST_CLASSICAL")));
        if (std::getenv("IROH_TEST_CREDIT")) {
            std::this_thread::sleep_for(std::chrono::milliseconds(80));
            c.set_max_concurrent_bi_streams(1);
            c.set_max_concurrent_uni_streams(1);
            c.set_receive_window(2 * 1024 * 1024);
        }
        if (auto cipher = std::getenv("IROH_TEST_CIPHER")) check(c.cipher_suite() == suite(cipher));
        if (std::getenv("IROH_TEST_BINDING")) {
            binding(c, serve);
            return 0;
        }
        if (upgrade && !std::getenv("IROH_TEST_BLOCKED")) {
            check(c.multipath());
            c.wait_direct();
            if (std::getenv("IROH_TEST_DIRECT_FIRST")) {
                for (int i = 0; i < 300 && c.paths().size() < 2; ++i)
                    std::this_thread::sleep_for(std::chrono::milliseconds(10));
                auto paths = c.paths();
                check(paths.size() >= 2);
                if (!serve) check(!paths.front().is_relay() && paths.front().id == 0);
            }
            bool relay = false, direct = false;
            for (auto& path : c.paths()) {
                relay |= path.is_relay() && !path.selected;
                if (!path.is_relay() && path.selected) {
                    if (auto wan = std::getenv("IROH_TEST_REMOTE_WAN")) check(path.remote.ip == wan);
                    direct = true;
                }
            }
            check(direct && relay);
            std::cerr << "C++ direct path validated, relay in reserve\n";
        }
        if (std::getenv("IROH_TEST_DATAGRAMS")) {
            datagrams(c, serve);
        } else if (std::getenv("IROH_TEST_CONTROL")) {
            controls(ep, c, serve);
        } else if (serve) {
            echo(c, ep);
        } else {
            std::string data;
            for (unsigned i = 0; i < 1048576; ++i) data += char(i);
            auto bi = c.open_bi();
            if (std::getenv("IROH_TEST_AFFINITY")) {
                bi.set_affinity(iroh::StreamAffinity::block());
                bi.set_priority(4);
                for (auto& path : c.paths())
                    if (path.is_relay()) bi.set_affinity(iroh::StreamAffinity::sticky(path.id));
                check(bi.affinity().mode == iroh::StreamAffinity::Mode::sticky);
            }
            bi.write_all(std::string_view(data).substr(0, 1024));
            auto first = std::getenv("IROH_TEST_SPLIT") ? prefix(bi) : std::string{};
            if (std::getenv("IROH_TEST_REMAP")) remap(ep, c);
            auto local = migrate(c, ep, argv[4]);
            std::optional<iroh::Path> before;
            size_t offset = 1024;
            if (std::getenv("IROH_TEST_RESTORE")) {
                before = restore(ep, c, bi, std::string_view(data).substr(offset, 1024));
                offset += 1024;
            }
            if (std::getenv("IROH_TEST_SENDER_LOSS")) ep.set_timeout(4000);
            bi.write_all(std::string_view(data).substr(offset));
            bi.finish();
            if (before) {
                check(first == std::string_view(data).substr(0, 1024));
                check(bi.read_to_end(data.size()) == std::string_view(data).substr(offset));
            } else check(first + bi.read_to_end(data.size()) == data);
            if (std::getenv("IROH_TEST_SENDER_LOSS")) ep.set_timeout(12000);
            auto uni = c.open_uni();
            uni.write_all("uni\0stream"sv);
            uni.finish();
            check(c.accept_uni().read_to_end(10) == "uni\0stream"sv);
            c.send_datagram("datagram");
            check(c.read_datagram() == "datagram");
            check_transfer(c, before);
            if (local) {
                auto paths = c.paths();
                check(paths.size() == 1 && paths[0].local == *local && paths[0].id != 0);
                check(paths[0].bytes_received >= data.size() && paths[0].bytes_sent >= data.size() - 1024);
                std::cerr << "Migrated to " << local->ip << ":" << local->port << '\n';
            }
            c.close();
        }
    } catch (const std::exception& e) {
        std::cerr << e.what() << std::endl;
        return 1;
    }
}
