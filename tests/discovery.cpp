#include <iroh.hpp>
#include <cstdlib>
#include <iostream>
#include <thread>

static void dns(uint16_t port, std::string_view mode) {
    iroh::Endpoint server({"127.0.0.1", 0}, iroh::Seed{});
    iroh::Endpoint client({"127.0.0.1", 0});
    iroh::DiscoveryConfig config;
    config.pkarr.reset();
    config.dns = iroh::DnsLookup{{"127.0.0.1", port}, "test.invalid.", 2000};
    client.set_discovery(config);
    server.listen({"dns"});
    std::cout << server.local_addr().port << std::endl;
    if (mode == "info") {
        auto info = client.resolve_info(server.id());
        if (info.address != server.addr() || info.user_data != "hello 👋") throw iroh::Error("bad DNS metadata");
        return;
    }
    if (mode == "truncated") {
        try { client.resolve(server.id()); }
        catch (const iroh::Error& e) {
            if (std::string_view(e.what()).contains("truncated")) return;
            throw;
        }
        throw iroh::Error("accepted truncated DNS");
    }
    auto connection = client.connect(server.id(), "dns");
    auto peer = server.accept();
    if (connection.remote_id() != server.id()) throw iroh::Error("incorrect DNS peer");
    connection.close();
    peer.wait_closed();
}

static void refresh(iroh::Pkarr directory, uint16_t silent, iroh::Endpoint& server) {
    iroh::Endpoint client({"127.0.0.1", 0});
    client.set_discovery({directory});
    client.set_timeout(2500);
    auto connect = [&](iroh::EndpointAddr addr) {
        auto c = client.connect(addr, "auto");
        auto p = server.accept();
        if (p.remote_id() != client.id() || c.remote_id() != server.id()) throw iroh::Error("bad refreshed ID");
        c.close();
        p.wait_closed();
    };
    connect(server.addr());
    connect({server.id(), {{"127.0.0.1", silent}}, {}});
    iroh::EndpointAddr unsupported{server.id(), {{"::1", silent}}, {}};
    connect(unsupported);
    auto reject = [&](iroh::EndpointAddr addr) {
        try { client.connect(addr, "auto"); }
        catch (const iroh::Error&) { return; }
        throw iroh::Error("unexpected discovery fallback");
    };
    iroh::Endpoint other({"127.0.0.1", 0});
    other.listen({"auto"});
    reject({server.id(), {other.local_addr()}, {}});
    iroh::DiscoveryConfig config{directory};
    config.refresh_on_failure = false;
    client.set_discovery(config);
    reject(unsupported);
}

static void automatic(iroh::Pkarr directory, uint16_t silent) {
    iroh::Endpoint server({"127.0.0.1", 0}, iroh::Seed{});
    iroh::Endpoint client({"127.0.0.1", 0});
    server.listen({"auto"});
    server.set_discovery({directory, iroh::PublishMode::relay_only});
    client.set_discovery({directory});
    std::this_thread::sleep_for(std::chrono::milliseconds(90));
    if (server.publish_status().published || server.publish_status().failures)
        throw iroh::Error("published an IP in relay-only mode");
    for (std::string invalid : {std::string(246, 'x'), std::string("\xed\xa0\x80"),
                                std::string("\xc0\x80"), std::string("\xf0\x9f")}) {
        try { server.set_user_data_for_address_lookup(invalid); }
        catch (const iroh::Error&) { continue; }
        throw iroh::Error("invalid metadata accepted");
    }
    std::string data(245, 'x');
    server.set_user_data_for_address_lookup(data);
    server.set_discovery({directory, iroh::PublishMode::ip_only, 400});
    auto wait = [&](uint64_t count) {
        for (int i = 0; i < 300; ++i) {
            auto status = server.publish_status();
            if (status.published >= count && status.last_error.empty()) return;
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        throw iroh::Error("publisher did not refresh");
    };
    wait(2);
    if (server.publish_status().failures != 1) throw iroh::Error("expected one failed update");
    if (client.resolve_info(server.id()).user_data != data) throw iroh::Error("missing metadata");
    refresh(directory, silent, server);
    auto c = client.connect(server.id(), "auto");
    auto peer = server.accept();
    if (peer.remote_id() != client.id() || c.remote_id() != server.id()) throw iroh::Error("wrong peer");
    auto first = server.publish_status().published;
    server.set_user_data_for_address_lookup(std::nullopt);
    wait(first + 1);
    if (client.resolve_info(server.id()).user_data) throw iroh::Error("metadata not cleared");
    first = server.publish_status().published;
    server.bind_addr({"::1", 0});
    wait(first + 1);
    auto updated = client.resolve(server.id());
    if (updated.ticket() != server.addr().ticket() || updated.addresses.size() != 2)
        throw iroh::Error("missing updated address");
    first = server.publish_status().published;
    server.set_user_data_for_address_lookup("auto updated");
    wait(first + 1);
    auto info = client.resolve_info_async(server.id()).get();
    if (info.address != updated || info.user_data != "auto updated") throw iroh::Error("stale metadata");
    server.clear_discovery();
    server.bind_addr({"127.0.0.1", 0});
    client.clear_discovery();
    bool rejected = false;
    try { client.resolve(server.id()); }
    catch (const iroh::Error&) { rejected = true; }
    if (!rejected) throw iroh::Error("lookup still enabled");
    c.close();
    peer.wait_closed();
    std::cout << updated.ticket() << '\n';
}

static void preset(iroh::Pkarr directory, const iroh::RelayConfig& relay) {
    auto cfg = iroh::EndpointConfig::n0();
    cfg.bind_addresses = {{"127.0.0.1", 0}, {"::1", 0}};
    cfg.relays = {relay};
    cfg.discovery->pkarr = directory;
    cfg.alpns = {"preset"};
    cfg.timeout_ms = 5000;
    auto server = iroh::Endpoint::bind(cfg, iroh::Seed{});
    server.wait_online();
    if (server.bound_sockets().size() != 2) throw iroh::Error("missing dual-stack sockets");
    cfg.alpns.clear();
    cfg.discovery->publish = iroh::PublishMode::disabled;
    auto client = iroh::Endpoint::bind(cfg);
    client.wait_online();
    auto wait = [&](uint64_t count) {
        for (int i = 0; i < 400; ++i) {
            if (server.publish_status().published >= count) return;
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        throw iroh::Error("no relay publication");
    };
    wait(1);
    server.set_user_data_for_address_lookup("auto updated");
    wait(2);
    auto peer = client.resolve(server.id());
    if (peer.relays.size() != 1 || peer.relays[0] != relay.url || !peer.addresses.empty())
        throw iroh::Error("expected only the configured relay in the directory");
    auto c = client.connect(server.id(), "preset");
    auto s = server.accept();
    if (s.remote_id() != client.id()) throw iroh::Error("incorrect client");
    c.wait_direct();
    c.send_datagram("direct");
    if (s.read_datagram() != "direct") throw iroh::Error("bad datagram");
    c.close();
    s.wait_closed();
    std::cout << peer.ticket() << '\n';
}

int main(int argc, char** argv) {
    try {
        if (argc == 2 && std::string_view(argv[1]) == "defaults") {
            auto cfg = iroh::EndpointConfig::n0();
            std::cout << cfg.discovery->pkarr->url << '\n';
            for (auto& relay : cfg.relays) std::cout << relay.url << ' ' << relay.quic_port << '\n';
            return 0;
        }
        if (argc == 7 && std::string_view(argv[3]) == "preset") {
            preset({argv[1], argv[2], 3000}, {argv[4], argv[5], uint16_t(std::stoi(argv[6]))});
            return 0;
        }
        if (argc != 4 && argc != 5) return 2;
        if (std::string_view(argv[1]) == "dns") {
            dns(uint16_t(std::stoi(argv[2])), argv[3]);
            return 0;
        }
        iroh::Pkarr directory{argv[1], argv[2], 3000};
        if (auto port = std::getenv("IROH_TEST_PROXY"))
            directory.http_proxy = iroh::Address{"127.0.0.1", uint16_t(std::stoi(port))};
        if (std::string_view(argv[3]) == "auto" && argc == 5) {
            automatic(directory, uint16_t(std::stoi(argv[4])));
            return 0;
        }
        auto expected = iroh::EndpointAddr::parse(argv[3]);
        auto found = directory.resolve_info(expected.id);
        if (found.address.ticket() != expected.ticket() || found.user_data != "hello café") return 3;
        iroh::Endpoint ep({"127.0.0.1", 0}, iroh::Seed{});
        ep.publish_info(directory, found);
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
