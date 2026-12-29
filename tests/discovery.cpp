#include <iroh.hpp>
#include <iostream>
#include <thread>

static void dns(uint16_t port, bool truncated) {
    iroh::Endpoint server({"127.0.0.1", 0}, iroh::Seed{});
    iroh::Endpoint client({"127.0.0.1", 0});
    iroh::DiscoveryConfig config;
    config.pkarr.reset();
    config.dns = iroh::DnsLookup{{"127.0.0.1", port}, "test.invalid.", 2000};
    client.set_discovery(config);
    server.listen({"dns"});
    std::cout << server.local_addr().port << std::endl;
    if (truncated) {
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

static void automatic(iroh::Pkarr directory) {
    iroh::Endpoint server({"127.0.0.1", 0}, iroh::Seed{});
    iroh::Endpoint client({"127.0.0.1", 0});
    server.listen({"auto"});
    server.set_discovery({directory, iroh::PublishMode::relay_only});
    client.set_discovery({directory});
    std::this_thread::sleep_for(std::chrono::milliseconds(90));
    if (server.publish_status().published || server.publish_status().failures)
        throw iroh::Error("published an IP in relay-only mode");
    server.set_discovery({directory, iroh::PublishMode::all, 400});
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
    auto c = client.connect(server.id(), "auto");
    auto peer = server.accept();
    if (peer.remote_id() != client.id() || c.remote_id() != server.id()) throw iroh::Error("wrong peer");
    auto first = server.publish_status().published;
    server.bind_addr({"::1", 0});
    wait(first + 1);
    auto updated = client.resolve(server.id());
    if (updated.ticket() != server.addr().ticket() || updated.addresses.size() != 2)
        throw iroh::Error("missing updated address");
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

int main(int argc, char** argv) {
    if (argc != 4) return 2;
    try {
        if (std::string_view(argv[1]) == "dns") {
            dns(uint16_t(std::stoi(argv[2])), std::string_view(argv[3]) == "truncated");
            return 0;
        }
        iroh::Pkarr directory{argv[1], argv[2], 3000};
        if (std::string_view(argv[3]) == "auto") {
            automatic(directory);
            return 0;
        }
        auto expected = iroh::EndpointAddr::parse(argv[3]);
        auto found = directory.resolve(expected.id);
        if (found.ticket() != expected.ticket()) return 3;
        iroh::Endpoint ep({"127.0.0.1", 0}, iroh::Seed{});
        ep.publish(directory, found);
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
