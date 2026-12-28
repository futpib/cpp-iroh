#include <iroh.hpp>
#include <cassert>
#include <iostream>
#include <thread>

using namespace std::string_view_literals;

static void expect(const iroh::Connection& c, iroh::EndpointId peer, std::string_view protocol,
                   bool resumed, bool early) {
    assert(c.remote_id() == peer && c.alpn() == protocol && c.hybrid_key_exchange());
    if (c.resumed() != resumed || c.early_data_accepted() != early) {
        std::cerr << "expected resume=" << resumed << " early=" << early
                  << ", got resume=" << c.resumed() << " early=" << c.early_data_accepted() << '\n';
        throw iroh::Error("session authentication or early data state mismatch");
    }
}

static constexpr auto message = "replay-safe\0request"sv;

static void exchange(iroh::Endpoint& client, iroh::Endpoint& server, std::string_view protocol,
                     bool resumed, bool early, bool opt_in = true) {
    auto open = [&]() -> std::pair<iroh::Connection, iroh::Stream> {
        if (opt_in) return client.connect_0rtt(server.addr(), protocol, message);
        auto c = client.connect(server.addr(), protocol);
        auto stream = c.open_bi();
        stream.write_all(message);
        stream.finish();
        return {c, stream};
    };
    auto [c, stream] = open();
    auto d = server.accept();
    expect(c, server.id(), protocol, resumed, early);
    expect(d, client.id(), protocol, resumed, early);
    auto rx = d.accept_bi();
    assert(stream.id() == 0 && rx.id() == 0);
    assert(rx.read_to_end(message.size()) == message);
    rx.write_all("reply");
    rx.finish();
    assert(stream.read_to_end(5) == "reply");
    c.close(5);
    d.wait_closed();
    assert(d.close_code() == 5);
}

int main() {
    try {
        iroh::Endpoint a({"127.0.0.1", 0}), b({"127.0.0.1", 0}), server({"127.0.0.1", 0});
        server.set_accept_0rtt(true);
        server.listen({"one", "two"});
        exchange(a, server, "one", false, false);
        exchange(a, server, "one", true, true);
        exchange(a, server, "one", true, false, false);
        exchange(a, server, "two", false, false);
        exchange(b, server, "one", false, false);
        exchange(a, server, "two", true, true);
        server.clear_sessions();
        exchange(a, server, "one", false, false);
        exchange(a, server, "one", true, true);
        server.set_accept_0rtt(false);
        exchange(a, server, "one", true, false);
        exchange(a, server, "one", true, false);
        a.clear_sessions();
        exchange(a, server, "one", false, false);
        std::string left("binary\0left"sv), right("binary\0right"sv);
        server.listen({left, right, std::string(255, '\0')});
        exchange(a, server, left, false, false);
        exchange(a, server, right, false, false);
        exchange(a, server, left, true, false);
        exchange(a, server, std::string(255, '\0'), false, false);
        server.listen({left});
        try {
            a.connect_0rtt(server.addr(), right, message);
            throw std::runtime_error("binary ALPN prefix accepted");
        } catch (const iroh::Error&) {}
        try {
            server.accept();
            throw std::runtime_error("wrong ALPN resumed");
        } catch (const iroh::Error& e) {
            assert(std::string_view(e.what()).contains("ALPN mismatch"));
        }
        server.listen({"one"}, b.id());
        try {
            a.connect_0rtt(server.addr(), "one", message);
            throw std::runtime_error("previously permitted client resumed despite new pin");
        } catch (const iroh::Error&) {}
        try {
            server.accept();
            throw std::runtime_error("server accepted wrong identity");
        } catch (const iroh::Error& e) {
            assert(std::string_view(e.what()).contains("mismatch"));
        }
        for (int i = 0; i < 2; ++i) {
            iroh::Endpoint restarted({"127.0.0.1", 0}, iroh::Seed{});
            restarted.set_accept_0rtt(true);
            restarted.listen({"restart"});
            exchange(a, restarted, "restart", false, false);
            exchange(a, restarted, "restart", true, true);
        }
        std::cout << "Tickets bound to ID and ALPN, 0-RTT acceptance and rejection OK\n";
    } catch (const std::exception& e) {
        std::cerr << e.what() << std::endl;
        return 1;
    }
}
