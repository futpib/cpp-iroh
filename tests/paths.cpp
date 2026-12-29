#include <iroh.hpp>
#include <algorithm>
#include <cassert>
#include <iostream>
#include <thread>

using namespace std::chrono_literals;
using iroh::StreamAffinity;

template<class F> void rejects(F f) {
    try { f(); }
    catch (const iroh::Error&) { return; }
    throw std::runtime_error("path operation should have failed");
}

static iroh::Path path(const iroh::Connection& c, uint64_t id) {
    for (auto& p : c.paths()) if (p.id == id) return p;
    throw std::runtime_error("missing path");
}

int main() {
    iroh::Endpoint a({"127.0.0.1", 0}), b({"127.0.0.1", 0});
    b.listen({"paths"});
    auto c = a.connect(b.addr(), "paths"), d = b.accept();
    assert(c.multipath());
    auto old = c.paths().at(0);
    auto next = a.bind_addr({"127.0.0.1", 0});
    c.open_path(b.local_addr(), next);
    for (int i = 0; i < 200 && c.paths().size() < 2; ++i) std::this_thread::sleep_for(10ms);
    auto routes = c.paths();
    assert(routes.size() == 2);
    auto alt = routes[0].local == next ? routes[0] : routes[1];
    assert(alt.id != old.id && alt.local == next);
    rejects([&] { c.prefer_path(9999); });
    c.set_path_policy(iroh::PathPolicy::lowest_rtt);
    assert(path(c, old.id).selected != path(c, alt.id).selected);
    c.set_path_policy(iroh::PathPolicy::round_robin);
    assert(path(c, alt.id).selected && path(c, old.id).selected);
    c.prefer_path(old.id);
    assert(path(c, old.id).selected && !path(c, alt.id).selected);

    auto paused = c.open_uni();
    paused.set_affinity(StreamAffinity::block());
    paused.set_priority(2);
    assert(paused.priority() == 2 && paused.affinity() == StreamAffinity::block());
    paused.write_all("later");
    paused.finish();

    auto pinned = c.open_uni();
    rejects([&] { pinned.set_affinity(StreamAffinity::sticky(9999)); });
    pinned.set_affinity(StreamAffinity::sticky(alt.id));
    assert(pinned.affinity() == StreamAffinity::sticky(alt.id));
    auto start = path(c, alt.id).bytes_sent;
    auto base = path(c, old.id).bytes_sent;
    std::string data(128 * 1024, 'a');
    pinned.write_all(data);
    auto rx = d.accept_uni();
    assert(rx.id() == pinned.id());
    rejects([&] { rx.set_priority(4); });
    std::string got;
    while (got.size() < data.size()) got += rx.read();
    assert(got == data);
    assert(path(c, alt.id).bytes_sent >= start + data.size());
    assert(path(c, old.id).bytes_sent - base < data.size() / 4);

    paused.set_affinity(StreamAffinity::any());
    assert(d.accept_uni().read_to_end(8) == "later");
    paused.wait_sent();
    c.abandon_path(alt.id);
    std::this_thread::sleep_for(180ms);
    pinned.write_all("tail");
    pinned.finish();
    b.set_timeout(180);
    try { rx.read(); return 1; } catch (const iroh::Timeout&) {}
    b.set_timeout(3000);
    rejects([&] { pinned.set_affinity(StreamAffinity::sticky(alt.id)); });
    pinned.set_affinity(StreamAffinity::sticky(old.id));
    assert(rx.read_to_end(4) == "tail");
    pinned.wait_sent();
    c.close();
    d.wait_closed();
    std::cout << "Preferred paths, sticky streams, blocking and reassigning after path loss OK\n";
}
