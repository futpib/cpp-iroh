#include <iroh.hpp>
#include <cassert>
#include <chrono>
#include <iostream>
#include <thread>

static void stage(const char* name) {
    std::cout << name << std::endl;
    std::string reply;
    if (!std::getline(std::cin, reply)) throw iroh::Error("test input closed");
}

static void wait_for(iroh::Endpoint& ep, std::vector<std::string> expected) {
    auto events = ep.watch();
    for (;;) {
        auto event = events.next();
        if (event.address && event.address->relays == expected) return;
    }
}

static void verify(iroh::Connection& c, const std::string& url) {
    auto paths = c.paths();
    assert(paths.size() == 1 && paths[0].is_relay() && paths[0].relay == url);
}

static void offline(const iroh::RelayConfig& relay) {
    iroh::EndpointConfig config;
    config.relays = {relay};
    config.timeout_ms = 150;
    auto client = iroh::Endpoint::bind(config);
    auto peer = iroh::Endpoint({"127.0.0.1", 0}).addr();
    peer.addresses.clear();
    peer.relays = {relay.url};
    auto start = std::chrono::steady_clock::now();
    try {
        client.connect(peer, "offline");
        throw iroh::Error("connected through an offline relay");
    } catch (const iroh::Timeout&) {}
    auto elapsed = std::chrono::steady_clock::now() - start;
    assert(elapsed >= std::chrono::milliseconds(100) && elapsed < std::chrono::seconds(2));
    client.set_timeout(5000);
    auto pending = client.connect_async(peer, "offline");
    assert(pending.wait_for(std::chrono::milliseconds(50)) == std::future_status::timeout);
    client.close();
    try {
        pending.get();
        throw iroh::Error("dial completed after close");
    } catch (const iroh::Closed&) {}
}

static void dynamic(const iroh::RelayConfig& first, const iroh::RelayConfig& second) {
    iroh::Endpoint a({"0.0.0.0", 0}), b({"0.0.0.0", 0});
    a.set_relays({first, second});
    a.listen({"live"});
    a.set_incoming_policy({iroh::IncomingAction::reject, iroh::IncomingAction::retry});
    assert(!b.insert_relay(first));
    b.wait_online();
    auto client = b.connect(a.addr(), "live");
    auto server = a.accept();
    assert(a.metrics().incoming_retried > 0);
    auto tx = client.open_bi();
    tx.write_all("one");
    auto rx = server.accept_bi();
    assert(rx.read(3) == "one");
    verify(client, first.url);
    auto events = b.watch();
    assert(!b.insert_relay(second));
    wait_for(b, {first.url, second.url});
    assert(b.insert_relay(second) == second);
    assert(b.remove_relay(first.url) == first);
    assert(!b.remove_relay(first.url));
    wait_for(b, {second.url});
    for (;;) {
        auto event = events.next();
        if (event.relay && event.relay->url == first.url && !event.relay->online) break;
    }
    tx.write_all("two");
    assert(rx.read(3) == "two");
    verify(client, second.url);
    verify(server, second.url);
    rx.write_all("ok");
    assert(tx.read(2) == "ok");
    assert(!b.insert_relay(first));
    wait_for(b, {second.url, first.url});
    assert(b.remove_relay(second.url) == second);
    tx.write_all("three");
    tx.finish();
    assert(rx.read_to_end(5) == "three");
    verify(server, first.url);
    verify(client, first.url);
    client.close();
    server.wait_closed();
    iroh::Endpoint pinned({"127.0.0.1", 0});
    pinned.use_relay(first.url, first.ca_bundle);
    assert(pinned.remove_relay(first.url) == first);
    assert(pinned.addr().addresses.empty() && pinned.addr().relays.empty());
}

static void report(const iroh::RelayConfig& first, const iroh::RelayConfig& second, bool v6) {
    iroh::Endpoint ep({v6 ? "::1" : "127.0.0.1", 0});
    ep.set_relays({first, second});
    auto events = ep.watch();
    for (;;) {
        auto result = ep.net_report();
        assert(result.relays.size() == 2);
        auto& a = result.relays[0];
        auto& b = result.relays[1];
        if (a.udp_rtt_us && b.udp_rtt_us && a.relay_rtt_us && b.relay_rtt_us) {
            assert((v6 ? result.global_v6 : result.global_v4) == ep.local_addr());
            assert(!(v6 ? result.global_v4 : result.global_v6));
            assert((v6 ? result.mapping_varies_by_dest_ipv6 : result.mapping_varies_by_dest_ipv4) == false);
            assert(!(v6 ? result.mapping_varies_by_dest_ipv4 : result.mapping_varies_by_dest_ipv6));
            assert(result.preferred_relay == (*a.udp_rtt_us <= *b.udp_rtt_us ? a.url : b.url));
            break;
        }
        events.next();
    }
    assert(ep.remove_relay(first.url) == first);
    assert(!ep.net_report().mapping_varies_by_dest_ipv4.has_value());
    assert(!ep.net_report().mapping_varies_by_dest_ipv6.has_value());
    assert(ep.net_report().preferred_relay == second.url);
}

static void partial(const std::vector<iroh::RelayConfig>& links) {
    auto first = links[0].url, second = links[1].url;
    iroh::Endpoint a({"0.0.0.0", 0}), b({"0.0.0.0", 0});
    a.set_relays(links);
    b.set_relays(links);
    a.listen({"test"});
    auto client = b.connect(a.addr(), "test");
    auto server = a.accept();
    verify(client, first);
    auto tx = client.open_bi();
    tx.write_all("before");
    auto rx = server.accept_bi();
    assert(rx.read(6) == "before");
    stage("connected");
    verify(client, first);
    verify(server, first);
    wait_for(a, {first, second});
    a.network_change();
    wait_for(a, {second});
    wait_for(b, {first, second});
    for (int i = 0; i < 300 && client.paths().front().relay == first; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    verify(client, second);
    tx.write_all("after");
    tx.finish();
    assert(rx.read_to_end(5) == "after");
    rx.write_all("reply");
    rx.finish();
    assert(tx.read_to_end(5) == "reply");
    verify(server, second);
    client.close(42);
    server.wait_closed();
    assert(server.close_code() == 42);
    std::cout << "survived partial outage" << std::endl;
}

int main(int argc, char** argv) {
    try {
        if (argc == 6 && std::string_view(argv[1]) == "startup") {
            iroh::Endpoint server({"127.0.0.1", 0});
            server.use_relay(argv[2], argv[3]);
            server.listen({"startup"});
            auto ticket = server.addr();
            ticket.addresses.push_back({"127.0.0.1", uint16_t(std::stoi(argv[5]))});
            iroh::EndpointConfig config;
            config.timeout_ms = 3000;
            config.relays = {{argv[2], argv[3]}};
            config.relays[0].http_proxy = iroh::Address{"127.0.0.1", uint16_t(std::stoi(argv[4]))};
            auto client = iroh::Endpoint::bind(config);
            assert(client.addr().relays.empty());
            auto c = client.connect(ticket, "startup"), d = server.accept();
            verify(c, argv[2]);
            c.send_datagram("started");
            assert(d.read_datagram() == "started");
            c.close();
            d.wait_closed();
            return 0;
        }
        if (argc == 5 && std::string_view(argv[1]) == "proxy") {
            iroh::Endpoint a({"127.0.0.1", 0}), b({"127.0.0.1", 0});
            iroh::RelayConfig relay{argv[2], argv[3]};
            relay.http_proxy = iroh::Address{"127.0.0.1", uint16_t(std::stoi(argv[4]))};
            auto bad = relay;
            bad.quic_port = 7842;
            try { a.set_relays({bad}); return 1; }
            catch (const iroh::Error&) {}
            a.use_relay(relay);
            assert(a.addr().addresses.empty());
            b.use_relay(relay.url, relay.ca_bundle);
            a.listen({"tunnel"});
            auto c = b.connect(a.addr(), "tunnel"), d = a.accept();
            c.send_datagram("inside");
            assert(d.read_datagram() == "inside");
            verify(d, relay.url);
            assert(!a.metrics().udp_bytes_sent && !a.metrics().udp_bytes_received);
            c.close();
            d.wait_closed();
            return 0;
        }
        if (argc == 5) {
            partial({{argv[1], argv[2]}, {argv[3], argv[4]}});
            return 0;
        }
        if (argc != 8) return 2;
        std::string first = argv[1], second = argv[3];
        bool v6 = std::string_view(argv[5]) == "ipv6";
        report({first, argv[2], uint16_t(std::stoi(argv[6]))}, {second, argv[4], uint16_t(std::stoi(argv[7]))}, v6);
        if (v6) return 0;
        std::vector<iroh::RelayConfig> options{{argv[5], argv[2]}, {first, argv[2]}, {second, argv[4]}};
        offline(options[0]);
        dynamic(options[1], options[2]);
        iroh::Endpoint a({"0.0.0.0", 0}), b({"0.0.0.0", 0});
        a.set_relays(options);
        b.set_relays(options);
        a.listen({"relay/1"});
        wait_for(a, {first, second});
        wait_for(b, {first, second});
        auto addr = a.addr();
        addr.relays = {second};
        auto client = b.connect(addr, "relay/1");
        auto server = a.accept();
        auto c = b.connect(a.addr(), "relay/1");
        auto d = a.accept();
        verify(client, second);
        verify(server, second);
        client.send_datagram("other");
        assert(server.read_datagram() == "other");
        verify(c, first);
        verify(d, first);
        client.close();
        server.wait_closed();
        auto tx = c.open_bi();
        tx.write_all("start");
        auto rx = d.accept_bi();
        assert(rx.read(5) == "start");
        iroh::Endpoint x({"127.0.0.1", 0}), y({"127.0.0.1", 0});
        x.set_relays({options[1]});
        y.set_relays({options[1]});
        y.listen({"direct/1"});
        auto udp = x.connect(y.addr(), "direct/1");
        auto receiver = y.accept();
        auto events = x.watch();
        x.wait_online();
        auto status = x.home_relay_status().at(0);
        assert(status.url == first && status.online && status.registrations == 1);
        for (int i = 0; i < 300 && udp.paths().size() < 2; ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        auto paths = udp.paths();
        assert(paths.size() == 2 && paths[0].selected && !paths[0].is_relay());
        assert(paths[1].is_relay() && !paths[1].selected);
        stage("registered");
        wait_for(x, {});
        wait_for(y, {});
        for (;;) {
            auto event = events.next();
            if (!event.relay || event.relay->online) continue;
            assert(!event.relay->last_error.empty() && event.relay->url == first);
            break;
        }
        udp.send_datagram("still direct");
        assert(receiver.read_datagram() == "still direct");
        wait_for(a, {second});
        wait_for(b, {second});
        tx.write_all("continued");
        assert(rx.read(9) == "continued");
        rx.write_all("reply");
        assert(tx.read(5) == "reply");
        verify(c, second);
        verify(d, second);
        stage("failed-over");
        wait_for(a, {first, second});
        wait_for(b, {first, second});
        x.wait_online();
        assert(x.home_relay_status().at(0).registrations >= 2);
        assert(a.metrics().relay_bytes_received && a.metrics().relay_bytes_queued);
        stage("reconnected");
        wait_for(a, {first});
        wait_for(b, {first});
        tx.write_all("finish");
        tx.finish();
        assert(rx.read_to_end(6) == "finish");
        rx.write_all("done");
        rx.finish();
        assert(tx.read_to_end(4) == "done");
        verify(c, first);
        verify(d, first);
        b.close(42, "done");
        assert(b.is_closed());
        d.wait_closed();
        assert(d.close_code() == 42 && d.close_reason() == "done");
        std::cout << "same stream survived both outages" << std::endl;
    } catch (const std::exception& e) {
        std::cerr << e.what() << std::endl;
        return 1;
    }
}
