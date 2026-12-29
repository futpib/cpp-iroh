#include <iroh.hpp>
#include <chrono>
#include <iostream>

using Clock = std::chrono::steady_clock;
static constexpr auto alpn = "cpp-iroh/bench/1";

static void round_trip(iroh::Connection& c, std::string_view data, const char* name) {
    auto start = Clock::now();
    auto stream = c.open_bi();
    stream.write_all(data);
    stream.finish();
    auto response = stream.read_to_end(data.size());
    auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - start);
    if (response != data) throw iroh::Error("incorrect benchmark reply");
    if (name) std::cout << name << " " << elapsed.count() << '\n';
}

int main(int argc, char** argv) {
    try {
        if (argc != 5 && argc != 6) return 2;
        size_t bytes = std::stoul(argv[2]) * 1048576;
        int rounds = std::stoi(argv[3]);
        iroh::Endpoint ep({argv[4], 0});
        ep.set_timeout(30000);
        if (argc == 5) {
            ep.listen({alpn});
            std::cout << ep.addr().ticket() << std::endl;
            auto connection = ep.accept();
            for (int i = 0; i < 61 + rounds; ++i) {
                auto stream = connection.accept_bi();
                auto data = stream.read_to_end(bytes);
                stream.write_all(data);
                stream.finish();
            }
            connection.wait_closed();
        } else {
            auto c = ep.connect(iroh::EndpointAddr::parse(argv[5]), alpn);
            std::string payload(bytes, '\0');
            for (size_t i = 0; i < payload.size(); ++i) payload[i] = char(i);
            for (int i = 0; i < 60; ++i)
                round_trip(c, std::string_view(payload).substr(i, 64), i < 10 ? nullptr : "ping");
            round_trip(c, std::string_view(payload).substr(0, 1048576), nullptr);
            for (int i = 0; i < rounds; ++i) {
                payload[0] = char(i);
                round_trip(c, payload, "bulk");
            }
            c.close();
        }
        ep.close();
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
