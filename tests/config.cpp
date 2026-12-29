#include <iroh.hpp>
#include <cassert>
#include <chrono>
#include <iostream>
#include <thread>

using namespace std::chrono_literals;

template<class F> void rejects(F f) {
    try { f(); }
    catch (const iroh::Error&) { return; }
    throw std::runtime_error("expected error");
}

static void datagrams() {
    iroh::Endpoint a({"127.0.0.1", 0}), b({"127.0.0.1", 0});
    auto limits = a.transport_config();
    limits.datagram_send_buffer = 1200;
    limits.datagram_receive_queue = 2;
    a.set_transport_config(limits);
    b.set_transport_config(limits);
    b.listen({"datagrams"});
    auto c = a.connect(b.addr(), "datagrams"), d = b.accept();
    assert(c.max_datagram_size() == 1150 && c.datagram_send_buffer_space() >= 1150);
    assert(!c.send_many_datagrams({}) && d.read_many_datagrams(0).empty());
    rejects([&] { c.send_many_datagrams({"first", std::string(1151, 'x')}); });
    assert(!c.stats().datagrams_queued);
    auto large = std::string(1150, 'z');
    assert(c.send_many_datagrams({large, large, "last"}) == 3);
    assert(c.stats().datagrams_evicted == 2);
    assert(d.read_datagram() == "last");
    assert(c.send_many_datagrams({"one", "two", "three"}) == 3);
    for (int i = 0; i < 500 && d.stats().datagrams_received != 4; ++i)
        std::this_thread::sleep_for(2ms);
    assert(d.stats().datagrams_dropped == 1);
    std::vector<std::string> expected{"two", "three"};
    assert(d.read_many_datagrams(8) == expected);
    auto first = d.read_many_datagrams_async(1);
    c.send_datagram_wait_async(large).get();
    c.send_datagram_wait("after");
    assert(first.get().at(0) == large && d.read_datagram() == "after");
    assert(c.stats().datagrams_evicted == 2);
    c.close();
    d.wait_closed();
}

static void credit(iroh::CongestionControl control) {
    iroh::Endpoint a({"127.0.0.1", 0}), b({"127.0.0.1", 0});
    auto limits = b.transport_config();
    limits.stream_window = 8192;
    limits.send_window = 32768;
    limits.receive_window = 32768;
    limits.max_uni_streams = 1;
    limits.max_bi_streams = 0;
    limits.multipath = false;
    limits.datagrams = false;
    limits.keep_alive_ms = 0;
    limits.congestion_control = control;
    b.set_transport_config(limits);
    assert(b.transport_config() == limits);
    auto bad = limits;
    bad.send_window = 0;
    rejects([&] { b.set_transport_config(bad); });
    assert(b.transport_config() == limits);
    b.listen({"credit"});
    auto c = a.connect(b.addr(), "credit"), d = b.accept();
    assert(!c.multipath() && !d.multipath());
    rejects([&] { b.set_transport_config(limits); });
    assert(!c.max_datagram_size() && !d.max_datagram_size() && !c.datagram_send_buffer_space());
    rejects([&] { c.send_datagram("x"); });
    rejects([&] { d.read_datagram(); });
    a.set_timeout(100);
    try { c.open_bi(); throw std::runtime_error("unexpected bidirectional stream"); }
    catch (const iroh::Timeout&) {}
    a.set_timeout(3000);
    auto first = c.open_uni();
    auto next = c.open_uni_async();
    assert(next.wait_for(50ms) == std::future_status::timeout);
    std::string payload(512 * 1024, 's');
    auto reader = d.accept_uni_async();
    auto write = first.write_all_async(payload);
    auto received = reader.get().read_to_end_async(payload.size());
    write.get();
    first.finish();
    assert(received.get() == payload);
    auto second = next.get();
    second.write_all("second");
    second.finish();
    assert(d.accept_uni().read_to_end(6) == "second");
    auto response = d.open_uni();
    auto reply = response.write_all_async(payload);
    auto echo = c.accept_uni().read_to_end_async(payload.size());
    reply.get();
    response.finish();
    assert(echo.get() == payload);
    c.close();
    d.wait_closed();
}

static void change_credit() {
    iroh::Endpoint client({"127.0.0.1", 0}), server({"127.0.0.1", 0});
    auto initial = server.transport_config();
    initial.max_bi_streams = initial.max_uni_streams = 0;
    server.set_transport_config(initial);
    server.listen({"window"});
    auto c = client.connect(server.addr(), "window"), d = server.accept();
    auto bi = c.open_bi_async();
    auto uni = c.open_uni_async();
    assert(bi.wait_for(50ms) == std::future_status::timeout);
    assert(uni.wait_for(50ms) == std::future_status::timeout);
    d.set_max_concurrent_bi_streams(1);
    auto first = bi.get();
    first.write_all("open");
    auto reader = d.accept_bi();
    assert(reader.read(4) == "open");
    assert(uni.wait_for(30ms) == std::future_status::timeout);
    d.set_max_concurrent_uni_streams(1);
    auto one = uni.get();
    d.set_max_concurrent_uni_streams(0);
    one.write_all("existing");
    one.finish();
    assert(d.accept_uni().read_to_end(8) == "existing");
    auto two = c.open_uni_async();
    assert(two.wait_for(50ms) == std::future_status::timeout);
    d.set_max_concurrent_uni_streams(2);
    auto second = two.get();
    auto third = c.open_uni();
    auto fourth = c.open_uni_async();
    assert(fourth.wait_for(50ms) == std::future_status::timeout);
    second.write_all("second");
    second.finish();
    assert(d.accept_uni().read_to_end(6) == "second");
    auto next = fourth.get();
    auto fifth = c.open_uni_async();
    assert(fifth.wait_for(50ms) == std::future_status::timeout);
    d.set_max_concurrent_uni_streams(3);
    auto last = fifth.get();
    assert(third.id() == second.id() + 4 && next.id() == third.id() + 4 && last.id() == next.id() + 4);
    rejects([&] { d.set_receive_window(100); });
    d.set_receive_window(initial.stream_window);
    assert(d.transport_config().receive_window == initial.stream_window);
    d.set_receive_window(4 * 1024 * 1024);
    assert(d.transport_config().max_bi_streams == 1 && d.transport_config().max_uni_streams == 3);
    assert(server.transport_config() == initial);
    std::string payload(4 * 1024 * 1024, 'w');
    auto read = reader.read_to_end_async(payload.size());
    first.write_all(payload);
    first.finish();
    assert(read.get() == payload);
    reader.finish();
    assert(first.read_to_end(1).empty());
    c.close();
    d.wait_closed();
    rejects([&] { d.set_max_concurrent_uni_streams(0); });
}

static void options() {
    iroh::Endpoint client({"127.0.0.1", 0}), server({"127.0.0.1", 0});
    std::string binary("old\0app", 7);
    server.listen({binary, "new"});
    auto limits = client.transport_config();
    limits.datagrams = limits.multipath = false;
    limits.stream_window = 8192;
    limits.receive_window = 32768;
    limits.congestion_control = iroh::CongestionControl::new_reno;
    iroh::ConnectOptions config{{"new", binary, binary}, limits};
    std::vector<std::string> seen;
    client.add_hooks({[&](const auto&, std::string_view name) -> std::optional<iroh::Rejection> {
        seen.emplace_back(name);
        if (name == "blocked") return iroh::Rejection{77, "blocked"};
        return std::nullopt;
    }});
    rejects([&] { client.connect_with_opts(server.addr(), "new", {{""}}); });
    try {
        client.connect_with_opts(server.addr(), "new", {{"blocked"}});
        throw std::runtime_error("hook did not check alternative protocols");
    } catch (const iroh::Rejected& e) { assert(e.code == 77); }
    seen.clear();
    auto c = client.connect_with_opts_async(server.addr(), "new", config).get();
    auto d = server.accept();
    assert(seen.size() == 2 && seen[0] == "new" && seen[1] == binary);
    assert(c.alpn() == binary && d.alpn() == binary);
    assert(!c.multipath() && !d.multipath() && !d.max_datagram_size());
    auto normal = client.connect(server.addr(), "new"), other = server.accept();
    assert(normal.alpn() == "new" && normal.multipath() && other.max_datagram_size());
    assert(client.transport_config() == iroh::TransportConfig{});
    auto tx = d.open_uni();
    std::string payload(256 * 1024, 'c');
    auto sent = tx.write_all_async(payload);
    auto received = c.accept_uni().read_to_end_async(payload.size());
    sent.get();
    tx.finish();
    assert(received.get() == payload);
    c.close();
    d.wait_closed();
    normal.close();
    other.wait_closed();
}

int main() {
    change_credit();
    options();
    datagrams();
    credit(iroh::CongestionControl::new_reno);
    credit(iroh::CongestionControl::cubic);
    credit(iroh::CongestionControl::bbr);
    std::cout << "Datagram batches, queue pressure, stream limits, flow control and congestion control OK\n";
}
