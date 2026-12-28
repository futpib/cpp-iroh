#include <iroh.hpp>
#include <cassert>
#include <iostream>
#include <thread>

using namespace std::string_view_literals;

template<class F> void invalid(F f) {
    try { f(); }
    catch (const iroh::Error&) { return; }
    throw std::runtime_error("expected stream operation to fail");
}

int main() {
    iroh::Endpoint a({"127.0.0.1", 0}), b({"127.0.0.1", 0});
    b.listen({"app"});
    auto c = a.connect(b.addr(), "app"), d = b.accept();
    // Stopped streams must release all write credit, including unsent bytes.
    for (int i = 0; i < 4; ++i) {
        auto s = c.open_uni();
        bool stopped = false;
        std::thread writer([&] {
            try { s.write_all(std::string(4 << 20, 'x')); }
            catch (const iroh::StreamStopped& e) { stopped = e.code == 57; }
        });
        auto r = d.accept_uni();
        assert(r.read(1) == "x");
        r.stop(57);
        writer.join();
        assert(stopped);
        auto next = c.open_uni();
        next.write_all("hello");
        next.finish();
        assert(d.accept_uni().read_to_end(5) == "hello");
        next.wait_sent();
    }
    auto sending = c.open_bi();
    sending.write_all("first");
    auto reading = d.accept_bi();
    assert(reading.read(5) == "first");
    sending.reset(4242);
    try { reading.read(); return 1; }
    catch (const iroh::StreamReset& e) { assert(e.code == 4242); }
    reading.write_all("other direction");
    reading.finish();
    assert(sending.read_to_end(15) == "other direction");
    reading.wait_sent();

    std::string data(8 << 20, '\0');
    for (size_t i = 0; i < data.size(); ++i) data[i] = char(i);
    std::thread sender([&] {
        auto s = d.open_uni();
        s.write_all(data);
        s.finish();
        s.wait_sent();
    });
    auto rx = c.accept_uni();
    size_t seen = 0;
    for (;;) {
        auto chunk = rx.read(257);
        if (chunk.empty()) break;
        assert(chunk == std::string_view(data).substr(seen, chunk.size()));
        seen += chunk.size();
    }
    assert(seen == data.size());
    sender.join();

    for (int i = 0; i < 140; ++i) {
        auto s = c.open_uni();
        s.finish();
        assert(d.accept_uni().read_to_end(0).empty());
    }
    for (size_t size : {0, 1, 1150}) {
        auto message = std::string(size, 'd');
        c.send_datagram(message);
        assert(d.read_datagram() == message);
    }
    invalid([&] { c.send_datagram(std::string(1151, 'x')); });
    invalid([&] { c.close(1ULL << 62); });
    invalid([&] { c.close(0, std::string(1025, 'x')); });
    constexpr auto code = (1ULL << 62) - 1;
    c.close(code, "done\0reading"sv);
    d.wait_closed();
    assert(d.close_code() == code && d.close_reason() == "done\0reading"sv);
    std::cout << "Stream cancellation, credit, delivery, datagram limits and close reasons OK\n";
}
