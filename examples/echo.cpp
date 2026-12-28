#include <iroh.hpp>
#include <iostream>

int main(int argc, char** argv) {
    try {
        constexpr auto alpn = "iroh-example/echo/0";
        iroh::Endpoint ep({"127.0.0.1", 0});
        ep.set_timeout(60000);
        if (argc == 1) {
            ep.listen({alpn});
            std::cout << ep.addr().ticket() << std::endl;
            auto connection = ep.accept();
            std::cerr << "Connected to " << connection.remote_id().hex() << '\n';
            auto stream = connection.accept_bi();
            stream.write_all(stream.read_to_end(1 << 20));
            stream.finish();
            connection.wait_closed();
        } else if (argc == 3) {
            auto address = iroh::EndpointAddr::parse(argv[1]);
            auto connection = ep.connect(address, alpn);
            auto stream = connection.open_bi();
            stream.write_all(argv[2]);
            stream.finish();
            std::cout << stream.read_to_end(1 << 20) << '\n';
            connection.close();
        } else {
            std::cerr << "Usage: echo [TICKET MESSAGE]\n";
            return 2;
        }
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
