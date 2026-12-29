#include <iroh.hpp>
#include <arpa/inet.h>
#include <atomic>
#include <cassert>
#include <chrono>
#include <iostream>
#include <thread>
#include <unistd.h>

using namespace std::string_view_literals;
using namespace std::chrono_literals;

template<class F> void closed(F f) {
    try { f(); }
    catch (const iroh::Closed&) { return; }
    throw std::runtime_error("operation succeeded after close");
}

static void observers() {
    std::shared_future<void> stopped;
    auto weak = [&] {
        iroh::Endpoint ep({"127.0.0.1", 0});
        auto handle = ep.weak_handle();
        assert(handle.upgrade()->id() == ep.id());
        stopped = ep.closed();
        ep.add_hooks({[handle](const iroh::EndpointAddr&, std::string_view) -> std::optional<iroh::Rejection> {
            assert(handle.upgrade());
            return std::nullopt;
        }});
        assert(stopped.wait_for(1ms) == std::future_status::timeout);
        return handle;
    }();
    assert(!weak.upgrade());
    assert(stopped.wait_for(1s) == std::future_status::ready);
    stopped.get();
    iroh::Endpoint a({"127.0.0.1", 0}), b({"127.0.0.1", 0});
    b.listen({"test"});
    std::shared_future<iroh::CloseInfo> closed;
    auto connection = [&] {
        auto c = a.connect(b.addr(), "test");
        auto handle = c.weak_handle();
        assert(handle.upgrade()->id() == c.id());
        closed = handle.closed().value();
        auto peer = b.accept();
        c.send_datagram("ok");
        assert(peer.read_datagram() == "ok");
        assert(closed.wait_for(1ms) == std::future_status::timeout);
        return handle;
    }();
    assert(!connection.upgrade() && !connection.closed());
    assert(closed.wait_for(1s) == std::future_status::ready);
    assert(closed.get().code == 0 && closed.get().stats.datagrams_queued == 1);
    b.set_timeout(5);
    try { b.wait_closed(); throw std::runtime_error("expected timeout"); }
    catch (const iroh::Timeout&) {}
}

int main() {
    observers();
    iroh::Endpoint a({"127.0.0.1", 0}), b({"127.0.0.1", 0});
    auto local = a.local_addr();
    auto v6 = a.bind_addr({"::1", 0});
    a.listen({"app"});
    b.listen({"app"});
    auto c = b.connect(a.addr(), "app");
    auto d = a.accept();
    auto e = a.connect(b.addr(), "app");
    auto f = b.accept();
    auto writer = c.open_bi();
    writer.write_all("x");
    auto reader = d.accept_bi();
    assert(reader.read(1) == "x");

    int silent = socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t n = sizeof(addr);
    assert(bind(silent, reinterpret_cast<sockaddr*>(&addr), n) == 0);
    assert(getsockname(silent, reinterpret_cast<sockaddr*>(&addr), &n) == 0);
    iroh::EndpointAddr unreachable{b.id(), {{"127.0.0.1", ntohs(addr.sin_port)}}, {}};

    std::atomic<unsigned> started = 0;
    std::thread accept([&] { ++started; closed([&] { a.accept(); }); });
    std::thread stream([&] { ++started; closed([&] { reader.read(); }); });
    std::thread datagram([&] { ++started; closed([&] { e.read_datagram(); }); });
    std::thread dial([&] { ++started; closed([&] { a.connect(unreachable, "app"); }); });
    std::thread wait([&] { ++started; d.wait_closed(); });
    while (started != 5) std::this_thread::yield();
    std::this_thread::sleep_for(25ms);

    constexpr auto reason = "service\0shutdown"sv;
    auto copy = a;
    auto endpoint_signal = a.closed();
    auto remote_signal = c.closed();
    auto local_signal = *d.weak_handle().closed();
    auto start = std::chrono::steady_clock::now();
    std::thread shutdown([&] { copy.close(71, reason); });
    a.close(71, reason);
    shutdown.join();
    accept.join();
    stream.join();
    datagram.join();
    dial.join();
    wait.join();
    close(silent);
    assert(std::chrono::steady_clock::now() - start < 5s);
    assert(a.is_closed() && copy.is_closed() && !b.is_closed());
    assert(endpoint_signal.wait_for(0ms) == std::future_status::ready);
    a.wait_closed();
    c.wait_closed();
    f.wait_closed();
    assert(remote_signal.get().code == 71 && remote_signal.get().reason == reason);
    assert(local_signal.get().code == 71 && local_signal.get().reason == reason);
    assert(d.closed().get().code == 71 && f.closed().get().reason == reason);
    for (auto& conn : {c, d, e, f}) {
        assert(conn.is_closed() && conn.close_code() == 71 && conn.close_reason() == reason);
    }
    closed([&] { a.listen({"app"}); });
    closed([&] { a.bind_addr({"::1", 0}); });
    closed([&] { a.set_accept_0rtt(true); });
    closed([&] { a.connect(b.addr(), "app"); });
    closed([&] { d.open_bi(); });
    a.close();

    iroh::Endpoint replacement(local);
    replacement.bind_addr(v6);
    replacement.listen({"app"});
    auto pending = b.connect(replacement.addr(), "app");
    replacement.listen({"app"}, a.id());
    try {
        replacement.accept();
        return 1;
    } catch (const iroh::Error& err) {
        assert(std::string_view(err.what()).contains("no longer matches"));
    }
    pending.wait_closed();
    assert(pending.close_code() == 1);
    replacement.close();
    b.close();
    std::cout << "Endpoint shutdown interrupted blocked calls and released both sockets OK\n";
}
