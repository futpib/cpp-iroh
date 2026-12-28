# cpp-iroh

A C++23 library for communicating with Rust Iroh endpoints. FTLC builds the entire static archive from source. Rust is only used for interoperability tests.

## Use from another FTLC project

On x86-64 Linux, install FTLC, Git, GNU Make, Bash, sed and binutils. The first build fetches pinned sources into `build/`. The archive uses FTLC's object format, so use the same FTLC version to build and consume it. Tested with 0.4.25.

```sh
make -C ~/code/cpp-iroh install
ftlc -std=c++23 -I"$HOME/.local/include" main.cpp -L"$HOME/.local/lib" -liroh -o app
```

To use a checkout directly, run `make` and point the include and library paths at `include/` and `build/`. No dependency headers or extra link flags are needed. Rebuild after changing compiler versions.

```cpp
#include <iroh.hpp>

std::string echo(const std::string& ticket, std::string_view request) {
    iroh::Endpoint ep({"0.0.0.0", 0});
    auto c = ep.connect(iroh::EndpointAddr::parse(ticket), "iroh-example/echo/0");
    auto stream = c.open_bi();
    stream.write_all(request);
    stream.finish();
    auto response = stream.read_to_end(1024 * 1024);
    c.close();
    return response;
}
```

Run `build/echo` in one terminal. Pass the printed ticket to `build/echo TICKET hello` in a second terminal within 60 seconds. See [examples/echo.cpp](examples/echo.cpp) for both sides and [iroh.hpp](include/iroh.hpp) for the complete public API.

## Behavior and limits

- Direct QUIC v1 over IPv4 or IPv6. Use a reachable numeric bind address for an advertised ticket. A wildcard address is for binding only. Dialing uses the first IP matching the socket family.
- TLS 1.3 uses Ed25519 raw public keys for both peers. Pass an optional 32-byte seed to keep the same identity across runs. The dialer pins the endpoint ID. The listener can pass an expected ID to `accept` or authorize the verified `remote_id()` before handling data. Exchange tickets using a trusted channel.
- Choose the same ALPN on both sides (1–255 bytes, no NUL). Streams carry arbitrary binary data. Call `finish()` to send FIN. `read()` returns an empty string at FIN. The datagram payload limit is 1150 bytes or less if constrained by the peer.
- Synchronous single-threaded API, one active connection per endpoint. Handles share state. Keep driving reads, writes or `wait_closed()` to process retransmissions and ACKs. Closing immediately after writing can discard queued data. Use a request/response protocol or let the recipient close after reading.
- Calls throw `iroh::Error`, including `iroh::Timeout` and `iroh::Closed`. The default wait is 10 seconds. Change it with `ep.set_timeout(milliseconds)`. Use bounded reads and discard the connection on a failed transfer.
- This is an experimental transport subset. No automatic discovery, NAT hole punching, relay dialing, multipath, session resumption, hybrid post-quantum key exchange, blobs, gossip or docs. Tickets preserve relay URLs and support IP addresses. Custom transports are rejected.

## Verification

`make check` runs the FTLC unit tests. `make test` also requires Python 3 and Cargo. It builds a Rust peer pinned to Iroh 1.7.0 and runs both connection directions over loopback, checks endpoint identities, tickets, 1 MiB binary streams, unidirectional streams, datagrams, and rejects mismatched IDs and ALPN. No public relays are contacted.

The [dependency build](tools/deps.sh) selects ngtcp2, picotls with its bundled minicrypto provider, and libsodium's Ed25519 implementation. It adapts ngtcp2's picotls provider and works around an FTLC indirect-call issue in the picotls declaration. See `build/NOTICES` for bundled dependency notices.
