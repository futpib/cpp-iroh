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

int main() {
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
    c.wait_closed();
    f.wait_closed();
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
