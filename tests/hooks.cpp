#include <iroh.hpp>
#include <cassert>
#include <iostream>

template<class F> void rejected(F f, uint64_t code) {
    try { f(); }
    catch (const iroh::Rejected& e) {
        assert(e.code == code);
        return;
    }
    throw std::runtime_error("expected rejection");
}

static void admission() {
    using iroh::IncomingAction;
    iroh::Endpoint a({"127.0.0.1", 0}), b({"127.0.0.1", 0});
    b.listen({"policy"});
    auto refuse = [&] {
        try { a.connect(b.addr(), "policy"); }
        catch (const iroh::Timeout&) { throw; }
        catch (const iroh::Error&) { return; }
        throw std::runtime_error("expected refusal");
    };
    a.set_timeout(400);
    b.set_incoming_policy({IncomingAction::ignore});
    try { a.connect(b.addr(), "policy"); throw std::runtime_error("expected silent drop"); }
    catch (const iroh::Timeout&) {}
    assert(b.metrics().incoming_ignored && !b.metrics().udp_bytes_sent);
    b.set_incoming_policy({IncomingAction::reject});
    refuse();
    assert(!b.metrics().incoming && b.metrics().incoming_refused);
    b.set_incoming_policy({IncomingAction::retry});
    a.set_timeout(3000);
    auto client = a.connect(b.addr(), "policy");
    auto server = b.accept();
    assert(b.metrics().incoming_retried > 0 && b.metrics().incoming == 1);
    auto tx = client.open_bi();
    tx.write_all("start");
    auto rx = server.accept_bi();
    assert(rx.read(5) == "start");
    b.set_incoming_policy({IncomingAction::accept, IncomingAction::accept, IncomingAction::accept, 0});
    refuse();
    tx.write_all("end");
    tx.finish();
    assert(rx.read_to_end(3) == "end");
    client.send_datagram("active");
    assert(server.read_datagram() == "active");
    client.close();
    server.wait_closed();
    b.set_incoming_policy({});
    auto next = a.connect(b.addr(), "policy"), other = b.accept();
    next.close();
    other.wait_closed();
}

int main() {
    admission();
    iroh::Endpoint a({"127.0.0.1", 0}), b({"127.0.0.1", 0});
    b.listen({"guarded"});
    std::string order;
    a.add_hooks({[&](const iroh::EndpointAddr& peer, std::string_view name) {
        assert(name == "guarded" && peer.id == b.id());
        assert(a.addr().id == a.id());
        order += "a";
        return std::nullopt;
    }});
    a.add_hooks({[&](const auto&, auto) {
        order += "b";
        return iroh::Rejection{17, "blocked"};
    }});
    a.add_hooks({[&](const auto&, auto) {
        order += "c";
        return std::nullopt;
    }});
    rejected([&] { a.connect_async(b.addr(), "guarded").get(); }, 17);
    assert(order == "ab");
    b.set_timeout(100);
    try { b.accept(); return 1; } catch (const iroh::Timeout&) {}
    b.set_timeout(5000);
    a.clear_hooks();

    b.add_hooks({{}, [&](const iroh::Connection& c) {
        assert(c.incoming() && c.remote_id() == a.id() && c.alpn() == "guarded");
        assert(!c.paths().empty());
        b.clear_hooks();
        return iroh::Rejection{57, "access denied"};
    }});
    auto c = a.connect(b.addr(), "guarded");
    rejected([&] { b.accept(); }, 57);
    c.wait_closed();
    assert(c.close_code() == 57 && c.close_reason() == "access denied");

    b.set_require_retry(true);
    auto retry = a.connect(b.addr(), "guarded");
    auto server = b.accept();
    assert(server.remote_id() == a.id());
    retry.close();
    server.wait_closed();
    b.set_require_retry(false);
    a.add_hooks({{}, [&](const iroh::Connection& conn) {
        assert(!conn.incoming() && conn.remote_id() == b.id());
        assert(!conn.early_data_accepted());
        order += "d";
        return std::nullopt;
    }});
    auto [client, tx] = a.connect_0rtt(b.addr(), "guarded", "verified");
    auto peer = b.accept();
    assert(peer.accept_bi().read_to_end(8) == "verified" && order == "abd");
    client.close();
    peer.wait_closed();
    std::cout << "Ordered hooks, early rejection, authenticated rejection and Retry OK\n";
}
