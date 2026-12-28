#include <iroh.hpp>
#include <iostream>

int main(int argc, char** argv) {
    if (argc != 4) return 2;
    try {
        iroh::Pkarr directory{argv[1], argv[2], 3000};
        auto expected = iroh::EndpointAddr::parse(argv[3]);
        auto found = directory.resolve(expected.id);
        if (found.ticket() != expected.ticket()) return 3;
        iroh::Endpoint ep({"127.0.0.1", 0}, iroh::Seed{});
        ep.publish(directory, found);
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
