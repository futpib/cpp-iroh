#include "iroh.hpp"

namespace iroh {

std::future<void> Stream::write_all_async(std::string data) {
    return std::async(std::launch::async, &Stream::write_all, *this, std::move(data));
}

std::future<void> Stream::wait_sent_async() {
    return std::async(std::launch::async, &Stream::wait_sent, *this);
}

std::future<std::string> Stream::read_async(size_t max_bytes) {
    return std::async(std::launch::async, &Stream::read, *this, max_bytes);
}

std::future<std::string> Stream::read_to_end_async(size_t limit) {
    return std::async(std::launch::async, &Stream::read_to_end, *this, limit);
}

std::future<void> Connection::wait_direct_async() {
    return std::async(std::launch::async, &Connection::wait_direct, *this);
}

std::future<Stream> Connection::open_bi_async() {
    return std::async(std::launch::async, &Connection::open_bi, *this);
}

std::future<Stream> Connection::open_uni_async() {
    return std::async(std::launch::async, &Connection::open_uni, *this);
}

std::future<Stream> Connection::accept_bi_async() {
    return std::async(std::launch::async, &Connection::accept_bi, *this);
}

std::future<Stream> Connection::accept_uni_async() {
    return std::async(std::launch::async, &Connection::accept_uni, *this);
}

std::future<std::string> Connection::read_datagram_async() {
    return std::async(std::launch::async, &Connection::read_datagram, *this);
}

std::future<std::vector<std::string>> Connection::read_many_datagrams_async(size_t max_count) {
    return std::async(std::launch::async, &Connection::read_many_datagrams, *this, max_count);
}

std::future<void> Connection::send_datagram_wait_async(std::string data) {
    return std::async(std::launch::async, &Connection::send_datagram_wait, *this, std::move(data));
}

std::future<void> Connection::wait_closed_async() {
    return std::async(std::launch::async, &Connection::wait_closed, *this);
}

std::future<EndpointAddr> Endpoint::resolve_async(EndpointId remote) const {
    return std::async(std::launch::async, &Endpoint::resolve, *this, remote);
}

std::future<EndpointInfo> Endpoint::resolve_info_async(EndpointId remote) const {
    return std::async(std::launch::async, &Endpoint::resolve_info, *this, remote);
}

std::future<Connection> Endpoint::accept_async() {
    return std::async(std::launch::async, [ep = *this]() mutable { return ep.accept(); });
}

std::future<Connection> Endpoint::connect_async(EndpointAddr remote, std::string alpn) {
    return std::async(std::launch::async,
        [ep = *this, peer = std::move(remote), name = std::move(alpn)]() mutable {
            return ep.connect(peer, name);
        });
}

std::future<Connection> Endpoint::connect_with_opts_async(EndpointAddr remote, std::string alpn, ConnectOptions options) {
    return std::async(std::launch::async,
        [ep = *this, peer = std::move(remote), name = std::move(alpn), opts = std::move(options)]() mutable {
            return ep.connect_with_opts(peer, name, opts);
        });
}

std::future<Connection> Endpoint::connect_with_opts_async(EndpointId remote, std::string alpn, ConnectOptions options) {
    return connect_with_opts_async(EndpointAddr{remote, {}, {}}, std::move(alpn), std::move(options));
}

std::future<Connection> Endpoint::connect_async(EndpointId remote, std::string alpn) {
    return connect_async(EndpointAddr{remote, {}, {}}, std::move(alpn));
}

std::future<std::pair<Connection, Stream>> Endpoint::connect_0rtt_async(
        EndpointAddr remote, std::string alpn, std::string request) {
    return std::async(std::launch::async, &Endpoint::connect_0rtt, *this,
                      std::move(remote), std::move(alpn), std::move(request));
}

std::future<void> Endpoint::close_async(uint64_t code, std::string reason) {
    return std::async(std::launch::async, &Endpoint::close, *this, code, std::move(reason));
}

}
