#include <iroh.hpp>
#include <cassert>
#include <iostream>

template<class F> void rejects(F f) {
    try {
        f();
    } catch (const iroh::Error&) {
        return;
    }
    throw std::runtime_error("expected rejection");
}

int main() {
    iroh::Endpoint ep({"127.0.0.1", 0}, iroh::Seed{});
    auto id = iroh::EndpointId::parse("3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29");
    assert(ep.id() == id);
    iroh::EndpointConfig config;
    config.bind_addresses = {{"127.0.0.1", 0}};
    config.alpns = {"configured"};
    config.transport.stream_window = 65536;
    auto configured = iroh::Endpoint::bind(config, iroh::Seed{});
    assert(configured.id() == id && configured.transport_config().stream_window == 65536);
    assert(configured.home_relay_status().empty() && configured.addr().addresses.size() == 1);
    config.bind_addresses.clear();
    rejects([&] { iroh::Endpoint::bind(config); });
    auto suites = iroh::Endpoint::supported_cipher_suites();
    assert(!suites.empty());
    ep.set_cipher_suites(suites);
    rejects([&] { ep.set_cipher_suites({}); });
    rejects([&] { ep.set_cipher_suites({suites.front(), suites.front()}); });
    rejects([&] { ep.set_cipher_suites({iroh::CipherSuite(0)}); });
    assert(iroh::EndpointId::parse(id.hex()) == id);

    iroh::EndpointAddr a{id, {{"::1", 65535}, {"127.0.0.1", 4242}, {"::1", 65535}}, {"https://example.org/"}};
    auto ticket = a.ticket();
    auto b = iroh::EndpointAddr::parse(ticket);
    assert(b.id == id && b.ticket() == ticket);
    assert(b.addresses.size() == 2 && b.addresses[0].ip == "127.0.0.1");
    assert(b.addresses[0].port == 4242 && b.addresses[1].port == 65535);
    assert(b.relays == a.relays);
    auto address = iroh::CustomAddr::parse("ffffffffffffffff_00ff80");
    assert(address.text() == "ffffffffffffffff_00ff80" && address.id == UINT64_MAX);
    assert(iroh::CustomAddr::from_bytes(address.bytes()) == address);
    assert(iroh::CustomAddr::parse("0_").data.empty());
    assert(iroh::CustomAddr::parse("42_").bytes().at(0) == 66);
    rejects([] { iroh::CustomAddr::parse("1_0"); });
    rejects([] { iroh::CustomAddr::parse("10000000000000000_"); });
    rejects([] { iroh::CustomAddr::parse("1_hh"); });
    rejects([] { iroh::CustomAddr::from_bytes("0"); });
    a.custom = {address, {0, ""}, address, {0, std::string(127, 'x')}};
    auto extra = iroh::EndpointAddr::parse(a.ticket());
    assert(extra.ticket() == a.ticket() && extra.custom.size() == 3 && extra.custom.back() == address);
    for (size_t i = 0; i < ticket.size(); ++i)
        rejects([&] { iroh::EndpointAddr::parse(ticket.substr(0, i)); });
    rejects([&] { iroh::EndpointAddr::parse(ticket + "a"); });
    rejects([] { iroh::EndpointId::parse(std::string(64, '0')); });
    rejects([] { iroh::EndpointId::parse("xyz"); });
    rejects([&] { ep.connect(ep.addr(), "test"); });
    rejects([&] { ep.accept(""); });
    rejects([&] { ep.bind_addr(ep.local_addr()); });
    rejects([&] { ep.bind_addr({"unresolved", 0}); });
    assert(ep.bound_sockets().size() == 1);
    iroh::Endpoint wildcard({"0.0.0.0", 0});
    assert(wildcard.bind_addr({"::", wildcard.local_addr().port}).port == wildcard.local_addr().port);
    assert(wildcard.bound_sockets().size() == 2 && wildcard.addr().addresses.empty());
    wildcard.set_external_addresses({{"203.0.113.1", 8888}, {"2001:db8::1", 9999}});
    assert(wildcard.addr().addresses.size() == 2);
    assert(!wildcard.net_report().has_udp());
    assert(wildcard.add_external_addr({"2001:db8::2", 5678}));
    assert(!wildcard.add_external_addr({"2001:db8::2", 5678}));
    assert(wildcard.remove_external_addr({"2001:db8:0::2", 5678}));
    assert(!wildcard.remove_external_addr({"2001:db8::2", 5678}));
    assert(!ep.remove_external_addr(ep.local_addr()));
    rejects([&] { wildcard.add_external_addr({"::", 1}); });
    rejects([&] { wildcard.set_external_addresses({{"0.0.0.0", 1}}); });
    assert(wildcard.addr().addresses.size() == 2);
    iroh::Endpoint dialer({"::1", 0});
    dialer.bind_addr({"127.0.0.1", 0});
    ep.listen({"test"});
    iroh::EndpointAddr remote{ep.id(), {{"::ffff:127.0.0.1", ep.local_addr().port}}, {}};
    try {
        dialer.connect(remote, "test");
        return 1;
    } catch (const iroh::Error& e) {
        assert(std::string_view(e.what()).contains("unreachable Iroh destination"));
    }
    remote.addresses.push_back(ep.local_addr());
    auto c = dialer.connect(remote, "test");
    auto d = ep.accept();
    assert(c.cipher_suite() == d.cipher_suite() && c.cipher_suite() == suites.front());
    rejects([&] { ep.set_cipher_suites(suites); });
    assert(c.remote_id() == ep.id() && d.remote_id() == dialer.id());
    c.close();
    d.wait_closed();
    iroh::Endpoint other({"127.0.0.1", 0});
    other.listen({"test"});
    remote.addresses.front() = other.local_addr();
    try {
        dialer.connect(remote, "test");
        return 1;
    } catch (const iroh::Error& e) {
        assert(std::string_view(e.what()).contains("peer endpoint ID mismatch"));
    }
    ep.set_timeout(10);
    try {
        ep.accept("test");
        return 1;
    } catch (const iroh::Timeout&) {}
    std::cout << "IDs, tickets, invalid inputs and timeouts OK\n";
}
