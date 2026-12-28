#include <iroh.hpp>
#include <iostream>
#include <cstdlib>

using namespace std::string_view_literals;

static void check(bool ok) {
    if (!ok) throw iroh::Error("interop check failed");
}

int main(int argc, char** argv) {
    try {
        if (argc < 4) return 2;
        bool serve = argv[1] == "serve"sv;
        std::string_view alpn = argv[2];
        iroh::Endpoint ep({argv[3], 0});
        ep.set_timeout(8000);
        if (auto url = std::getenv("IROH_TEST_RELAY")) {
            ep.use_relay(url, std::getenv("IROH_TEST_CA"));
            check(ep.addr().addresses.empty());
        }
        std::cout << ep.id().hex() << ' ' << ep.local_addr().port << ' ' << ep.addr().ticket() << std::endl;
        auto c = serve
            ? ep.accept(alpn, argc == 5 ? std::optional(iroh::EndpointId::parse(argv[4])) : std::nullopt)
            : ep.connect(iroh::EndpointAddr::parse(argv[4]), alpn);
        std::cout << "peer " << c.remote_id().hex() << std::endl;
        check(c.alpn() == alpn);
        check(c.hybrid_key_exchange() != bool(std::getenv("IROH_TEST_CLASSICAL")));
        if (serve) {
            auto bi = c.accept_bi();
            auto data = bi.read_to_end(4 << 20);
            bi.write_all(data);
            bi.finish();
            auto uni = c.accept_uni();
            auto tx = c.open_uni();
            tx.write_all(uni.read_to_end(4096));
            tx.finish();
            c.send_datagram(c.read_datagram());
            c.wait_closed();
        } else {
            std::string data;
            for (unsigned i = 0; i < 1048576; ++i) data += char(i);
            auto bi = c.open_bi();
            bi.write_all(data);
            bi.finish();
            check(bi.read_to_end(data.size()) == data);
            auto uni = c.open_uni();
            uni.write_all("uni\0stream"sv);
            uni.finish();
            check(c.accept_uni().read_to_end(10) == "uni\0stream"sv);
            c.send_datagram("datagram");
            check(c.read_datagram() == "datagram");
            c.close();
        }
    } catch (const std::exception& e) {
        std::cerr << e.what() << std::endl;
        return 1;
    }
}
