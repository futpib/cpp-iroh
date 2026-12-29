#include <iroh.hpp>
#include <algorithm>
#include <cassert>
#include <iostream>
#include <thread>

// Keep more than one connection window in flight. A blocked writer on
// one stream must not prevent the application from reading another.
static void multiplex(iroh::Connection& c, iroh::Connection& d) {
    auto size = c.transport_config().stream_window * 3 / 2;
    assert(size * 12 > c.transport_config().send_window);
    std::vector<iroh::Stream> tx, rx;
    std::vector<std::thread> writers;
    for (int i = 0; i < 12; ++i) {
        tx.push_back(c.open_bi());
        tx.back().write_all("x");
        rx.push_back(d.accept_bi());
        assert(rx.back().read(1) == "x");
    }
    for (auto& stream : tx) {
        writers.emplace_back([stream, size]() mutable {
            auto data = std::string(size, char(stream.id()));
            stream.write_all(data);
            stream.finish();
            assert(stream.read_to_end(data.size()) == data);
            stream.wait_sent();
        });
    }
    std::reverse(rx.begin(), rx.end());
    for (auto& stream : rx) {
        auto data = stream.read_to_end(size);
        assert(data == std::string(size, char(stream.id())));
        stream.write_all(data);
        stream.finish();
    }
    for (auto& writer : writers) writer.join();
}

int main() {
    iroh::Endpoint listener({"127.0.0.1", 0}), dialer({"127.0.0.1", 0});
    listener.bind_addr({"::1", 0});
    dialer.bind_addr({"::1", 0});
    listener.listen({"first", "second"});
    auto addresses = listener.addr();
    assert(addresses.addresses.size() == 2);
    std::vector<std::thread> clients;
    for (int i = 0; i < 6; ++i) {
        clients.emplace_back([&, i] {
            std::string name = i % 2 ? "first" : "second";
            auto address = addresses;
            address.addresses = {addresses.addresses[i % 2]};
            auto c = dialer.connect(address, name);
            auto path = c.paths().front();
            assert(path.remote == address.addresses.front() && path.local == dialer.bound_sockets()[i % 2]);
            assert(c.remote_id() == listener.id() && c.alpn() == name);
            auto stream = c.open_bi();
            std::string message(512 * 1024 + i, 'A' + i);
            stream.write_all(message);
            stream.finish();
            assert(stream.read_to_end(message.size()) == message);
            c.close(10 + i);
            assert(c.is_closed());
        });
    }
    std::vector<iroh::Connection> connections;
    for (size_t i = 0; i < clients.size(); ++i) {
        connections.push_back(listener.accept());
        assert(connections.back().remote_id() == dialer.id());
    }
    // No client can finish before all six connections coexist.
    std::vector<uint64_t> codes;
    for (auto& c : connections) {
        assert(!c.is_closed());
        auto stream = c.accept_bi();
        auto message = stream.read_to_end(1 << 20);
        stream.write_all(message);
        stream.finish();
        c.wait_closed();
        codes.push_back(c.close_code());
    }
    for (auto& t : clients) t.join();
    std::sort(codes.begin(), codes.end());
    for (size_t i = 0; i < clients.size(); ++i) assert(codes[i] == 10 + i);
    auto c = dialer.connect(addresses, "first");
    auto d = listener.accept();
    multiplex(c, d);
    c.close();
    d.wait_closed();
    std::cout << "Twelve simultaneous streams read in reverse order OK\n";
    std::cout << "Six simultaneous connections, IPv4, IPv6, two ALPNs, independent close codes OK\n";
}
