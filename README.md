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

## Finding an endpoint by ID

```cpp
iroh::Pkarr directory;
auto peer = directory.resolve(iroh::EndpointId::parse(id_hex));
auto connection = ep.connect(peer, "my-protocol/1");
```

`resolve` makes an HTTPS request to `https://dns.iroh.link/pkarr` by default and verifies the signed DNS packet against the requested endpoint ID. Set `directory.url` and `directory.ca_bundle` for a private service. Returned addresses can be stale. Validate the destinations against your application's network policy before dialing.

Nothing is published automatically. Calling `ep.publish(directory, ep.addr())` explicitly advertises the addresses in that argument, including any private addresses, to the configured service. The call sends one signed update with a default DNS TTL of 60 seconds. It does not schedule refreshes. Use a stable seed for a persistent ID.

## Relays

Call `ep.use_relay("https://relay.example.org/")` on both endpoints before dialing or accepting. The relay must support `iroh-relay-v3`. This opens a TLS-verified WebSocket, signs the URL-bound challenge and advertises a relay-only ticket. The endpoints still authenticate each other over QUIC. Pass a PEM bundle or DER certificate file as the second argument to use private roots. The default CA file is `/etc/ssl/certs/ca-certificates.crt`.

Relay selection is explicit. Configure a trusted URL for the recipient's home relay. The library never connects to arbitrary URLs from a parsed ticket. Call `ep.use_direct()` between connections to return to UDP. There is no automatic reconnect or background keepalive. Re-register after a lost relay connection.

## Behavior and limits

- Direct QUIC v1 over IPv4 or IPv6. Use a reachable numeric bind address for an advertised ticket. A wildcard address is for binding only. Dialing shares the timeout across matching addresses and retries unreachable or silent addresses. Authentication errors stop the dial.
- TLS 1.3 uses Ed25519 raw public keys for both peers. Connections prefer X25519MLKEM768 and fall back to X25519 for classical peers. Inspect the negotiated result with `connection.hybrid_key_exchange()`. Pass an optional 32-byte seed to keep the same identity across runs. The dialer pins the endpoint ID. The listener can pass an expected ID to `accept` or authorize the verified `remote_id()` before handling data. Exchange tickets using a trusted channel.
- Choose the same ALPN on both sides (1–255 bytes, no NUL). Streams carry arbitrary binary data. Call `finish()` to send FIN. `read()` returns an empty string at FIN. The datagram payload limit is 1150 bytes or less if constrained by the peer.
- Synchronous single-threaded API, one active connection per endpoint. Handles share state. Keep driving reads, writes or `wait_closed()` to process retransmissions and ACKs. Closing immediately after writing can discard queued data. Use a request/response protocol or let the recipient close after reading.
- Calls throw `iroh::Error`, including `iroh::Timeout` and `iroh::Closed`. The default wait is 10 seconds. Change it with `ep.set_timeout(milliseconds)`. Use bounded reads and discard the connection on a failed transfer.
- This is an experimental transport subset. No automatic publishing, NAT hole punching, automatic path upgrades, multipath, session resumption, blobs, gossip or docs. Tickets preserve relay URLs and support IP addresses. Custom transports are rejected.

## Verification

`make check` runs the FTLC unit tests. `make test` also requires Python 3, the OpenSSL CLI and Cargo. It builds a Rust peer pinned to Iroh 1.7.0 and runs both connection directions over loopback, checks hybrid-only and classical-only peers, endpoint identities, tickets, 1 MiB binary streams, unidirectional streams, datagrams, and rejects mismatched IDs and ALPN. The suite also starts a local Rust HTTPS relay, verifies the selected path on the Rust peer and checks certificate rejection. A local HTTPS fixture passes signed DNS data between C++ and Rust `iroh-dns` and checks rejection of an altered signature. No public relays or discovery servers are contacted.

To check a cloned Rust workspace, run `make test-checkout IROH_SRC=../iroh`. This uses Cargo path overrides for the four Iroh crates in an isolated copy of the fixture.

The [dependency build](tools/deps.sh) selects ngtcp2, picotls with its bundled minicrypto provider and mlkem-native, libsodium's Ed25519 implementation, BLAKE3 and Mbed TLS. It adapts ngtcp2's picotls provider and works around an FTLC indirect-call issue in the picotls declaration. See `build/NOTICES` for bundled dependency notices.
