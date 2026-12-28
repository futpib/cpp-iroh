#include <iroh.hpp>
#include <cassert>
#include <iostream>

int main(int argc, char** argv) {
    if (argc != 4) return 2;
    int count = std::stoi(argv[3]);
    int i = 0;
    auto phase = "startup";
    try {
        iroh::Endpoint server({"127.0.0.1", 0}), fixed({"127.0.0.1", 0});
        server.use_relay(argv[1], argv[2]);
        fixed.use_relay(argv[1], argv[2]);
        server.listen({"churn"});
        auto ticket = server.addr();
        auto active = fixed.connect(ticket, "churn");
        auto other = server.accept();
        auto tx = active.open_bi();
        tx.write_all("x");
        auto rx = other.accept_bi();
        assert(rx.read(1) == "x");
        for (; i < count; ++i) {
            phase = "register";
            iroh::Endpoint client({"127.0.0.1", 0});
            client.use_relay(argv[1], argv[2]);
            phase = "connect";
            auto c = client.connect(ticket, "churn");
            phase = "accept";
            auto d = server.accept();
            assert(c.remote_id() == server.id() && d.remote_id() == client.id());
            phase = "request";
            auto stream = c.open_bi();
            stream.write_all("request");
            stream.finish();
            auto response = d.accept_bi();
            assert(response.read_to_end(7) == "request");
            phase = "response";
            response.write_all("reply");
            response.finish();
            assert(stream.read_to_end(5) == "reply");
            phase = "close";
            c.close(i + 1);
            d.wait_closed();
            assert(d.close_code() == uint64_t(i + 1));
            if ((i + 1) % 256 == 0 || i + 1 == count) {
                phase = "retained connection";
                tx.write_all("y");
                assert(rx.read(1) == "y");
                rx.write_all("z");
                assert(tx.read(1) == "z");
                std::cout << i + 1 << " new identities, original stream active" << std::endl;
            }
        }
        active.close(77);
        other.wait_closed();
        assert(other.close_code() == 77);
    } catch (const std::exception& e) {
        std::cerr << "After " << i << " identities during " << phase << ": " << e.what() << '\n';
        return 1;
    }
}
