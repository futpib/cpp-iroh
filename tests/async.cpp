#include <iroh.hpp>
#include <cassert>
#include <iostream>
#include <thread>

using namespace std::chrono_literals;
using namespace std::string_literals;

template<class F> void rejects(F fn) {
    try { fn(); }
    catch (const iroh::Error&) { return; }
    throw std::runtime_error("expected failure");
}

static void graceful() {
    std::promise<void> accepted, notify, other, finished;
    auto ready = notify.get_future();
    auto second = other.get_future();
    auto done = finished.get_future();
    iroh::Endpoint client({"127.0.0.1", 0}), server({"127.0.0.1", 0});
    iroh::Router router(server);
    router.accept("z", [&](iroh::Connection c) {
        accepted.set_value();
        ready.get();
        c.send_datagram("done");
        c.wait_closed();
        finished.set_value();
    }, [&] {
        assert(router.is_shutdown() && !server.is_closed());
        assert(second.wait_for(2s) == std::future_status::ready);
        notify.set_value();
        assert(done.wait_for(3s) == std::future_status::ready);
    });
    router.accept("a", [](iroh::Connection) { throw std::runtime_error("incorrect handler"); },
                  [&] { other.set_value(); });
    router.start(2);
    auto c = client.connect_with_opts(server.addr(), "a", {{"z"}});
    assert(c.alpn() == "z" && !router.is_shutdown());
    accepted.get_future().get();
    auto finish = std::async(std::launch::async, [&] { router.shutdown(); });
    assert(c.read_datagram() == "done");
    c.close();
    finish.get();
    router.shutdown();
    assert(router.is_shutdown() && server.is_closed());
    assert(router.stats().failed == 0);
}

int main() {
    graceful();
    iroh::Endpoint a({"127.0.0.1", 0}), b({"127.0.0.1", 0});
    b.listen({"test"});
    auto incoming = b.accept_async();
    auto connecting = a.connect_async(b.addr(), "test");
    auto c = connecting.get();
    auto d = incoming.get();
    c.wait_direct_async().get();
    auto stream = d.accept_bi_async();
    auto s = c.open_bi();
    auto read = s.read_to_end_async(4096);
    assert(read.wait_for(20ms) == std::future_status::timeout);
    s.write_all_async("hello\0world"s).get();
    s.finish();
    auto received = stream.get();
    auto part = received.read_async(5).get();
    auto rest = received.read_to_end_async(100).get();
    assert(part == "hello" && rest == "\0world"s);
    received.write_all_async(rest).get();
    received.finish();
    received.wait_sent_async().get();
    assert(read.get() == rest);
    auto uni = d.accept_uni_async();
    auto out = c.open_uni();
    out.write_all("hi");
    out.finish();
    assert(uni.get().read_to_end_async(4).get() == "hi");
    auto blocked = d.read_datagram_async();
    auto gone = d.wait_closed_async();
    a.close_async(25, "all done").get();
    gone.get();
    assert(d.close_code() == 25 && d.close_reason() == "all done");
    rejects([&] { blocked.get(); });
    auto waiting = b.accept_async();
    b.close();
    rejects([&] { waiting.get(); });

    iroh::Endpoint client({"127.0.0.1", 0}), server({"127.0.0.1", 0});
    iroh::Router router(server);
    rejects([&] { router.start(); });
    router.accept("x", [](iroh::Connection c) {
        auto s = c.accept_bi();
        s.write_all(s.read_to_end(1024));
        s.finish();
        s.wait_sent();
        c.wait_closed();
    }).accept("x\0y"s, [](iroh::Connection c) {
        c.send_datagram(c.read_datagram());
        c.wait_closed();
    }).accept("fail", [](iroh::Connection c) {
        c.read_datagram();
        throw std::runtime_error("test error");
    });
    rejects([&] { router.accept("x", [](iroh::Connection) {}); });
    router.start(4);
    rejects([&] { router.start(); });
    rejects([&] { router.accept("more", [](iroh::Connection) {}); });
    auto addr = router.endpoint().addr();
    auto bad = client.connect_async(addr, "fail").get();
    bad.send_datagram("trigger");
    bad.wait_closed();
    assert(bad.close_code() == 1);
    std::vector<std::future<iroh::Connection>> futures;
    for (int i = 0; i < 4; ++i) futures.push_back(client.connect_async(addr, i % 2 ? "x" : "x\0y"s));
    std::vector<iroh::Connection> connections;
    for (auto& future : futures) connections.push_back(future.get());
    auto message = connections[0].read_datagram_async();
    connections[0].send_datagram("hello");
    assert(message.get() == "hello");
    connections[2].send_datagram("other");
    assert(connections[2].read_datagram_async().get() == "other");
    for (int i : {1, 3}) {
        auto tx = connections[i].open_bi();
        tx.write_all_async("payload").get();
        tx.finish();
        assert(tx.read_to_end_async(32).get() == "payload");
    }
    for (auto& conn : connections) conn.close();
    for (int i = 0; i < 200 && router.stats().completed < 4; ++i) std::this_thread::sleep_for(5ms);
    auto stats = router.stats();
    assert(stats.accepted == 5 && stats.completed == 4 && stats.failed == 1 && stats.last_error == "test error");
    auto [regular, reply] = client.connect_0rtt_async(addr, "x", "request").get();
    assert(reply.read_to_end(10) == "request");
    regular.close();
    auto pending = client.connect(addr, "x");
    auto stopped = pending.wait_closed_async();
    router.shutdown();
    stopped.get();
    assert(server.is_closed() && pending.is_closed());
    std::cout << "Asynchronous streams and connections, protocol routing and shutdown OK\n";
}
