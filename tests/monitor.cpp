#include <iroh.hpp>
#include <cassert>
#include <iostream>

using iroh::EventKind;

static iroh::Event next(iroh::EventStream& events, EventKind kind) {
    for (;;) {
        auto event = events.next();
        if (event.kind == kind) return event;
    }
}

static void expect_closed(iroh::EventStream events) {
    try { events.next(); }
    catch (const iroh::Closed&) { return; }
    throw std::runtime_error("watch should have closed");
}

static iroh::EventStream unowned() {
    iroh::Endpoint ep({"127.0.0.1", 0});
    auto events = ep.watch();
    assert(events.next().address == ep.addr());
    return events;
}

int main() {
    expect_closed(unowned());
    iroh::Endpoint a({"127.0.0.1", 0}), b({"127.0.0.1", 0});
    a.set_timeout(3000);
    b.set_timeout(3000);
    a.wait_online();
    auto outgoing = a.watch();
    auto incoming = b.watch();
    auto slow = b.watch(1);
    assert(outgoing.next().address == a.addr());
    assert(incoming.next().address == b.addr());
    assert(!incoming.try_next());
    assert(a.home_relay_status().empty());
    a.network_change();
    assert(outgoing.next().kind == EventKind::network_changed);
    assert(a.metrics().network_changes >= 1);

    b.listen({"watch"});
    auto c = a.connect(b.addr(), "watch"), d = b.accept();
    auto sent = next(outgoing, EventKind::connected);
    auto received = next(incoming, EventKind::connected);
    assert(sent.connection_id == c.id() && sent.remote_id == b.id() && !sent.incoming);
    assert(received.connection_id == d.id() && received.remote_id == a.id() && received.incoming);
    assert(received.alpn == "watch");
    auto paths = c.watch();
    assert(paths.next().connection_id == c.id());
    auto initial = paths.next();
    assert(initial.kind == EventKind::path_opened);
    assert(initial.path->remote == b.local_addr() && initial.path->congestion_window > 0);
    auto other = a.connect(b.addr(), "watch"), second = b.accept();
    assert(other.id() != c.id() && d.id() != second.id());
    assert(a.remote_info(b.id()).size() == 2);
    assert(a.remote_info(a.id()).empty());
    other.close();
    second.wait_closed();
    assert(!paths.try_next());
    auto alt = a.bind_addr({"127.0.0.1", 0});
    assert(next(outgoing, EventKind::address_changed).address == a.addr());
    c.open_path(b.local_addr(), alt);
    auto opened = next(paths, EventKind::path_opened);
    assert(opened.path->local == alt && opened.connection_id == c.id());
    c.prefer_path(opened.path->id);
    auto changed = next(paths, EventKind::path_changed);
    assert(changed.connection_id == c.id());
    c.abandon_path(initial.path->id);
    assert(next(paths, EventKind::path_closed).path->id == initial.path->id);

    auto tx = c.open_uni();
    std::string data(65536, 'x');
    tx.write_all(data);
    tx.finish();
    assert(d.accept_uni().read_to_end(data.size()) == data);
    tx.wait_sent();
    c.send_datagram("hi");
    assert(d.read_datagram() == "hi");
    auto active = b.remote_info();
    assert(active.size() == 1 && active[0].connection_id == d.id());
    assert(active[0].incoming && active[0].remote_id == a.id());
    assert(active[0].stats.stream_bytes_received == data.size());
    assert(active[0].stats.datagrams_received == 1);
    assert(c.stats().datagrams_queued == 1 && c.stats().stream_bytes_sent == data.size());
    assert(a.metrics().udp_bytes_sent > data.size() && b.metrics().udp_bytes_received > data.size());
    assert(a.metrics().outgoing == 2 && b.metrics().incoming == 2);
    c.close(72, "finished");
    d.wait_closed();
    auto closed = next(paths, EventKind::closed);
    assert(closed.stats->packets_sent > 0 && closed.code == 72);
    expect_closed(paths);
    auto last = slow.next();
    assert(slow.dropped() > 1 && last.kind == EventKind::closed);
    assert(last.code == 72 && last.reason == "finished" && last.stats->packets_received > 0);
    assert(b.metrics().closed == 2 && b.remote_info().empty());
    while (incoming.try_next()) {}
    auto waiter = std::async(std::launch::async, expect_closed, incoming);
    b.close();
    waiter.get();
    assert(d.stats().stream_bytes_received == data.size());
    assert(d.stats().packets_received >= last.stats->packets_received);
    std::cout << "Lifecycle, path and address events, bounded watchers and retained statistics OK\n";
}
