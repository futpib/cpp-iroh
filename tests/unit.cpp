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
    assert(iroh::EndpointId::parse(id.hex()) == id);

    iroh::EndpointAddr a{id, {{"::1", 65535}, {"127.0.0.1", 4242}, {"::1", 65535}}, {"https://example.org/"}};
    auto ticket = a.ticket();
    auto b = iroh::EndpointAddr::parse(ticket);
    assert(b.id == id && b.ticket() == ticket);
    assert(b.addresses.size() == 2 && b.addresses[0].ip == "127.0.0.1");
    assert(b.addresses[0].port == 4242 && b.addresses[1].port == 65535);
    assert(b.relays == a.relays);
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
    ep.set_timeout(10);
    try {
        ep.accept("test");
        return 1;
    } catch (const iroh::Timeout&) {}
    std::cout << "IDs, tickets, invalid inputs and timeouts OK\n";
}
