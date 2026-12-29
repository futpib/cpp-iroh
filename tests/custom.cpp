#include <iroh.hpp>
#include <cassert>
#include <iostream>
#include <thread>

static void bridge(iroh::CustomTransport src, iroh::CustomTransport dst) {
    try {
        for (;;) {
            auto packet = src.take_packet();
            assert(packet.peer == dst.local_addr());
            assert(dst.deliver(src.local_addr(), packet.data));
        }
    } catch (const iroh::Closed&) {}
}

template<class F> void rejects(F f) {
    try { f(); }
    catch (const iroh::Error&) { return; }
    throw std::runtime_error("expected rejection");
}

static void transfer(iroh::Connection& c, iroh::Connection& d, uint64_t path) {
    auto tx = c.open_uni();
    tx.set_affinity(iroh::StreamAffinity::sticky(path));
    std::string data(128 * 1024, 'z');
    tx.write_all(data);
    tx.finish();
    auto rx = d.accept_uni();
    assert(rx.read_to_end(data.size()) == data);
    tx.wait_sent();
}

int main() {
    auto a = iroh::Endpoint::custom_only();
    auto b = iroh::Endpoint::custom_only();
    iroh::CustomAddr left{0x8100, std::string("a\0a", 3)}, right{0x8100, "b"};
    assert(a.bound_sockets().empty() && b.bound_sockets().empty());
    auto x = a.add_custom_transport(left), y = b.add_custom_transport(right);
    assert(!x.try_take_packet());
    rejects([&] { a.local_addr(); });
    rejects([&] { a.add_custom_transport(left); });
    rejects([&] { x.deliver({2, "other"}, "bad"); });
    rejects([&] { x.deliver(right, ""); });
    assert(a.addr().custom.front() == left);
    auto dest = iroh::EndpointAddr::parse(b.addr().ticket());
    assert(dest.custom.front() == right);
    auto ab = std::async(std::launch::async, bridge, x, y);
    auto ba = std::async(std::launch::async, bridge, y, x);
    b.listen({"custom"});
    b.set_incoming_policy({iroh::IncomingAction::accept, iroh::IncomingAction::reject, iroh::IncomingAction::retry});
    auto c = a.connect(dest, "custom"), d = b.accept();
    assert(b.metrics().incoming_retried > 0);
    assert(c.remote_id() == b.id() && d.remote_id() == a.id());
    auto path = c.paths().at(0);
    assert(path.is_custom() && !path.is_ip() && !path.is_relay());
    assert(path.custom == right && path.local_custom == left && path.selected);
    assert(d.paths().at(0).custom == left);
    transfer(c, d, path.id);
    d.send_datagram("custom");
    assert(c.read_datagram() == "custom");
    assert(a.metrics().custom_bytes_queued >= 128 * 1024);
    assert(!a.metrics().udp_bytes_sent && !b.metrics().udp_bytes_received);
    a.set_timeout(50);
    try { c.wait_direct(); return 1; } catch (const iroh::Timeout&) {}
    a.set_timeout(3000);
    auto events = c.watch();
    events.next();
    events.next();
    a.bind_addr({"127.0.0.1", 0});
    c.open_path(b.bind_addr({"127.0.0.1", 0}));
    c.wait_direct();
    iroh::Event opened;
    do { opened = events.next(); } while (opened.kind != iroh::EventKind::path_opened);
    assert(opened.path->is_ip());
    transfer(c, d, opened.path->id);
    assert(a.metrics().udp_bytes_sent >= 128 * 1024);
    c.close();
    d.wait_closed();
    auto mixed = a.connect(b.addr(), "custom"), peer = b.accept();
    assert(mixed.paths().at(0).is_ip());
    auto routes = mixed.watch();
    do { opened = routes.next(); } while (!opened.path || !opened.path->is_custom());
    assert(opened.path->custom == right);
    mixed.open_path(right);
    rejects([&] { mixed.open_path(iroh::CustomAddr{99, "missing"}); });
    mixed.prefer_path(opened.path->id);
    transfer(mixed, peer, opened.path->id);
    mixed.close();
    peer.wait_closed();
    a.close();
    b.close();
    ab.get();
    ba.get();
    assert(!x.stats().outgoing_dropped && !y.stats().incoming_dropped);
    rejects([&] { x.deliver(right, "closed"); });
    std::cout << "Custom-only connection, opaque addresses and mixed UDP paths OK\n";
}
