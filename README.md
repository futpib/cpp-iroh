# cpp-iroh

A C++23 library for communicating with Rust Iroh endpoints. FTLC builds the entire static archive from source. Rust is only used for interoperability tests.

## Use from another FTLC project

On x86-64 Linux, install FTLC, Git, GNU Make, Bash, sed, patch and binutils. The first build fetches pinned sources into `build/`. The archive uses FTLC's object format, so use the same FTLC version to build and consume it. Tested with 0.4.25.

```sh
make -C ~/code/cpp-iroh install
ftlc -std=c++23 -I"$HOME/.local/include" main.cpp -L"$HOME/.local/lib" -liroh -o app
```

The installation includes a relocatable `cpp-iroh.pc`. If you use pkg-config, build with

```sh
export PKG_CONFIG_PATH="$HOME/.local/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
ftlc main.cpp $(pkg-config --cflags --libs cpp-iroh) -o app
```

`pkg-config --variable=ftlc cpp-iroh` identifies the compiler and target that built the library. The package version is 0 for the unversioned development tree. Re-run `make install` after changing compiler versions. Make checks the compiler version and rebuilds the archive as needed.

To use a checkout directly, run `make` and point the include and library paths at `include/` and `build/`. The archive contains preprocessed sources so the installed library works even if the build tree is removed. No dependency headers or extra link flags are needed.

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

### Opting into the n0 services

The ordinary constructor and a default `EndpointConfig` use direct UDP with no directory or relay service. To opt into public services, bind with the n0 preset.

```cpp
auto cfg = iroh::EndpointConfig::n0();
cfg.alpns = {"example/1"};
auto ep = iroh::Endpoint::bind(cfg);
ep.wait_online();
auto id = ep.id().hex();
auto connection = ep.accept();
```

Binding starts registration with the four n0 relays from Iroh 1.7.0 and enables QUIC address discovery. It binds IPv4 and IPv6 wildcard sockets and discovers local addresses. All configured binds must succeed. For IPv4 only, set `cfg.bind_addresses = {{"0.0.0.0", 0}}`. Tickets and authenticated peers can see IP addresses. The public signed directory receives the endpoint ID, relay URLs and any user data you choose to set.

`wait_online()` waits for a relay registration. Check `ep.publish_status().published` separately before sharing just an ID. You can start a dial immediately after binding. If a ticket's direct address fails while registration is pending, the dial waits for a matching trusted relay within the original timeout.

For a client, omit `cfg.alpns`, set `cfg.discovery->publish = iroh::PublishMode::disabled` before binding and use `ep.connect(iroh::EndpointId::parse(id), "example/1")`. The preset uses signed HTTPS lookup. DNS TXT lookup is an explicit choice. To use private services, replace **both** `cfg.relays` and `cfg.discovery->pkarr` before binding. Constructing the configuration makes no network requests.

## Serving several peers

Call `listen` before advertising a ticket. The worker keeps processing QUIC traffic for all connections, including while an application thread blocks in `accept` or reads a different stream.

```cpp
iroh::Endpoint ep({"127.0.0.1", 0});
ep.listen({"example/1", "example/2"});
auto first = ep.accept();
auto second = ep.accept();
```

Dispatch each connection to an application thread or handle them sequentially. `connection.alpn()` identifies the negotiated protocol. The single-protocol convenience overload `accept(alpn, expected_id)` configures the listener before waiting. Use a consistent listener configuration while accepting concurrently. Each call times out independently. See [the concurrency test](tests/concurrency.cpp) for a runnable example.

### Offering several protocol versions

```cpp
iroh::ConnectOptions opts;
opts.additional_alpns = {"example/2", "example/1"};
opts.transport_config = ep.transport_config();
opts.transport_config->keep_alive_ms = 8000;
auto c = ep.connect_with_opts(peer, "example/3", opts);
auto protocol = c.alpn();
```

The listener chooses the first common ALPN in its own preference order. A client may offer up to 32 distinct protocols. Its pre-connect hooks check every offer before dialing. A connection offering multiple ALPNs uses a full handshake because session tickets are bound to one protocol. `opts.transport_config` and `opts.path_policy` apply to that connection only. Both `connect_with_opts` and `connect_with_opts_async` accept an address or a bare ID.

### Futures and protocol routing

Blocking calls have asynchronous counterparts. For example, `auto f = ep.connect_async(addr, "example/1")` starts connecting immediately. `auto c = f.get()` returns the authenticated connection or rethrows its exception. The future owns its inputs and a copy of the handle. Keep the future until completion. Each outstanding asynchronous call uses a `std::async` thread, and destroying the last future can wait for that thread. Closing the endpoint interrupts pending transport waits.

Use a router to serve multiple protocols with a bounded number of concurrent handlers.

```cpp
iroh::Router router(ep);
router.accept("echo/1", [](iroh::Connection c) {
    auto s = c.accept_bi();
    s.write_all(s.read_to_end(65536));
    s.finish();
    s.wait_sent();
}).accept("ping/1", [](iroh::Connection c) {
    c.send_datagram(c.read_datagram());
    c.wait_closed();
});
router.start(4);
```

Configure handlers before starting. The registration order sets ALPN preference. Each handler receives an authenticated connection and can use the ordinary blocking API. A handler exception closes its connection. `router.stats()` reports counts and the latest error.

A started router owns the listener. Call `router.shutdown()` to stop dispatching work, close its endpoint, interrupt blocked operations and join the handlers. The destructor does the same. An optional third argument to `router.accept` registers a shutdown callback with no arguments. These callbacks run concurrently once shutdown starts and before the endpoint closes. They can signal active handlers to finish a request. Avoid waiting for the endpoint to close inside a callback. Use `router.is_shutdown()` to check whether shutdown has started.

### Endpoint hooks

Use `ep.add_hooks` to check destinations before an outbound lookup or dial, and to authorize authenticated connections before returning them from `connect`, `accept` or dispatching them to a router.

```cpp
iroh::EndpointHooks policy;
policy.after_handshake = [trusted](const iroh::Connection& c) -> std::optional<iroh::Rejection> {
    if (c.incoming() && c.remote_id() != trusted) return iroh::Rejection{17, "unknown peer"};
    return std::nullopt;
};
ep.add_hooks(std::move(policy));
```

Here `trusted` is an `iroh::EndpointId`. The optional `before_connect` callback takes the requested `EndpointAddr` and ALPN. Hooks run in registration order on the calling threads, which can run concurrently. Capture `[weak = ep.weak_handle()]` in an endpoint's own hooks and use `weak.upgrade()` to get an optional endpoint without creating a reference cycle. `clear_hooks()` removes hooks for subsequent calls. Rejection raises `iroh::Rejected` locally. After authentication it also sends the close code and reason to the peer. Outbound connections using an after-handshake hook defer the first request until approval, including on resumption. To require a QUIC Retry on the listener, call `ep.set_require_retry(true)` before advertising.

For transport-specific rules before the handshake, set an `iroh::IncomingPolicy` on the listening endpoint. Its `ip`, `relay` and `custom` fields each take `iroh::IncomingAction::accept`, `retry`, `reject` or `ignore`. Retry asks the sender to repeat its request with a QUIC token. Reject immediately refuses it and ignore sends no response. Set `max_pending` to limit the queue waiting for `accept()` (default 64). Zero pauses new arrivals. Existing connections stay active. The three admission counters in `ep.metrics()` count initial packets, so a single attempt can increment them more than once.

### Watching an endpoint

```cpp
auto events = ep.watch();
for (;;) {
    auto event = events.next();
    if (event.kind == iroh::EventKind::closed)
        std::cout << event.remote_id.hex() << " received "
                  << event.stats->stream_bytes_received << " stream bytes\n";
}
```

`ep.watch()` starts with the current address, relay statuses and active authenticated connections with their paths. It then reports changes, including network notifications, new handshakes, path selection and closure. `connection.watch()` filters by the stable, endpoint-local `connection.id()`. A successful authentication is visible even when an application hook subsequently rejects the connection. Events carry snapshots. Keeping a watcher alive does not retain the connection or endpoint.

`next()` uses the endpoint timeout at subscription time. `try_next()` returns an empty optional when idle. Both throw `iroh::Closed` after the last event on shutdown. Copies share the queue. A slow subscriber loses the oldest events beyond its capacity (default 256, maximum 4096). Check `dropped()` and refresh from `ep.remote_info()`, optionally filtered by peer ID. See [the monitoring test](tests/monitor.cpp) for an example.

`ep.metrics()` counts handshakes, closures, UDP bytes, relay packets by byte count and network changes. Relay sends count bytes accepted into the outgoing queue. `ep.home_relay_status()` reports the URL, registration count and latest error for each configured relay. `ep.wait_online()` waits for at least one configured relay and returns immediately in direct mode. `connection.stats()` retains packet, stream and datagram counters after closure. Datagram drops count local receive queue overflows. Inspect `connection.paths()` for the current RTT, congestion window, in-flight bytes and loss per validated path.

## Streams and shutdown

Use `ep.transport_config()` to read the current `iroh::TransportConfig`. Change the copy and call `ep.set_transport_config(config)` before use. This clears cached sessions. Options include idle timeout, keepalive interval (zero disables keepalives), multipath, datagrams, stream limits and congestion control (NewReno, CUBIC or BBR).

The defaults match the Rust transport's CUBIC controller, 100 concurrent streams of each type and 1,250,000-byte per-stream window. This window fits 100 ms of data at 100 Mbit/s. C++ sets both connection windows to 10,000,000 bytes. Larger windows can increase memory use. Each connection window must fit at least one stream window, which must be at least 4 KiB. `open_bi()` and `open_uni()` wait for peer credit, subject to the endpoint timeout. The asynchronous variants return futures.

For an active connection, use `c.set_max_concurrent_bi_streams(n)`, `c.set_max_concurrent_uni_streams(n)` or `c.set_receive_window(bytes)`. These affect how much the peer can send. Increases can unblock the peer immediately. Reductions take effect as the peer uses previously granted credit. `c.transport_config()` returns the connection's settings, including overrides.

`write_all` queues data with bounded buffering. Call `finish()` to send FIN, then `wait_sent()` to wait for transport acknowledgment. If the application needs to know that the recipient processed a request, wait for an application response. On a bidirectional stream, finishing or canceling one direction leaves the other direction usable.

Use `stream.reset(code)` to abort a send and `stream.stop(code)` to cancel a receive. A peer reset raises `iroh::StreamReset` on reads. A peer stop raises `iroh::StreamStopped` on writes or when waiting for delivery. Both expose the peer's `code`. Use `connection.close(code, reason)` for an application close. Codes are unsigned 62-bit integers and the local close reason can contain up to 1024 bytes. After `wait_closed()`, inspect `close_code()` and `close_reason()`.

Call `ep.close(code, reason)` to stop accepting, interrupt pending dials and blocked reads, and close all connections on a shared endpoint. It waits up to three seconds for QUIC to drain, or less if the endpoint timeout is shorter, then releases its UDP sockets and shuts down relay workers. Network operations on closed handles throw `iroh::Closed`. Check `ep.is_closed()` from other threads. Dropping the last handle without calling `close` skips the drain wait.

`ep.closed()` and `connection.closed()` return shared futures without starting threads or keeping the handles alive. The first signals when shutdown begins, including when the last owner disappears. The second returns `CloseInfo` with the code, reason and statistics at closure. `connection.weak_handle().closed()` returns an empty optional if the connection was already dropped when the call began. Use `wait_closed()` on either object for a blocking wait with the endpoint timeout.

### Datagram batches

Use `c.max_datagram_size()` to check the negotiated payload limit. An empty optional means datagrams are unavailable. `c.send_many_datagrams(messages)` checks the whole batch for oversized entries, then queues it under one lock. A successful return counts queued items. Delivery and ordering are unreliable. `c.read_many_datagrams(n)` waits for one datagram and returns up to `n` in arrival order. Pass zero to return immediately.

The outgoing queue defaults to 1 MiB including frame overhead. Ordinary sends can evict older datagrams. Inspect `c.datagram_send_buffer_space()` or use `send_datagram_wait` to wait for room. The incoming queue keeps the most recent 128 datagrams by default. Adjust `datagram_send_buffer` (bytes) and `datagram_receive_queue` (packet count) on the transport config. Connection stats count outbound evictions separately from receive drops. See [the configuration test](tests/config.cpp).

## TLS configuration

`iroh::Endpoint::supported_cipher_suites()` lists the default TLS 1.3 preferences on this CPU. On supported x86-64 CPUs the library uses picotls Fusion for AES-128-GCM and AES-256-GCM. ChaCha20-Poly1305 remains available on all supported systems. To restrict the list, call `ep.set_cipher_suites({iroh::CipherSuite::chacha20_poly1305_sha256})` before connecting or listening. Changing suites clears cached sessions. Read `connection.cipher_suite()` for the negotiated result.

Call `ep.set_key_exchange(iroh::KeyExchange::hybrid_only)` to require X25519MLKEM768. The other policies are `prefer_hybrid` (default) and `x25519_only`. Set this before using the endpoint. An authenticated connection exposes the TLS exporter via `connection.export_keying_material(output, label, context)`. Supply a writable byte span, a nonempty label of at most 249 bytes without NUL and an optional binary context. For a TLS channel binding use a 32-byte buffer, the label `EXPORTER-Channel-Binding` and an empty context.

## Resuming a session

Keep an endpoint alive to reuse TLS sessions. The cache is in memory, bound to the peer ID and ALPN, with up to 256 tickets in each direction by default and a ten-minute lifetime. Call `ep.set_max_tls_tickets(n)` to resize the client cache. Zero disables saving client tickets. Call `ep.clear_sessions()` to forget tickets in both directions. Full handshakes require both signatures. Resumption requires a matching ticket and fresh key exchange. A server keeps the authenticated client ID with each single-use ticket and checks the current listener pin. To pin before advertising, use `ep.listen({"my-protocol/1"}, expected_id)`.

Regular `connect` waits for authentication. For a request that is safe to replay, the client can send it with the handshake on the first bidirectional stream.

```cpp
auto [c, response] = ep.connect_0rtt(peer, "my-protocol/1", "get-version");
auto version = response.read_to_end(1024);
```

The request half is already finished. Without a usable ticket or if early data is rejected, the request goes over the authenticated connection. Inspect `c.resumed()` and `c.early_data_accepted()` separately. Early data is optional even when the session resumes. A C++ server must explicitly enable it with `ep.set_accept_0rtt(true)` before listening. Treat 0-RTT as replayable. Avoid it for state changes or operations that must run exactly once.

## Finding an endpoint by ID

```cpp
iroh::Pkarr directory;
auto peer = directory.resolve(iroh::EndpointId::parse(id_hex));
auto connection = ep.connect(peer, "my-protocol/1");
```

`resolve` makes an HTTPS request to `https://dns.iroh.link/pkarr` by default and verifies the signed DNS packet against the requested endpoint ID. Set `directory.url` and `directory.ca_bundle` for a private service. Returned addresses can be stale. Validate the destinations against your application's network policy before dialing.

Alternatively, enable lookup on the endpoint and dial a bare ID or a ticket. A working ticket connects without a directory request. If its routes are incompatible, unreachable or silent, the dialer looks up the same ID once within the remaining dial timeout. Authentication errors stop the dial. Set `config.refresh_on_failure = false` to limit automatic lookups to bare IDs and empty tickets.

```cpp
ep.set_discovery({directory});
auto connection = ep.connect(iroh::EndpointId::parse(id_hex), "my-protocol/1");
```

Lookup alone keeps publication off. To publish automatically, use `ep.set_discovery({directory, iroh::PublishMode::relay_only})` for relay URLs or `iroh::PublishMode::all` to include IP addresses, including private addresses. A separate worker signs and sends changes, refreshes every five minutes with a 30-second DNS TTL, and retries failures with backoff. Check `ep.publish_status()` for counts and the most recent error. `ep.clear_discovery()` stops the worker and disables lookup. It cannot recall records that have already been sent.

For DNS TXT lookup set `config.dns = iroh::DnsLookup{{"127.0.0.1", 53}, "dns.iroh.link"}` on an `iroh::DiscoveryConfig` and pass it to `ep.set_discovery(config)`. The resolver must be a numeric address. This explicitly selects DNS for lookups. It never silently switches a signed lookup to DNS. DNS provides unsigned routing information, so use a trusted resolver. The TLS handshake still verifies the endpoint ID. The DNS client accepts UDP responses and reports truncation.

For one signed update, call `ep.publish(directory, ep.addr())`. This sends every address in the argument with a default DNS TTL of 60 seconds. Use a stable seed for a persistent ID.

Use `ep.set_user_data_for_address_lookup("room 1")` to add public application metadata to automatic updates. Pass `std::nullopt` to clear it. For a single update use `ep.publish_info(directory, {ep.addr(), "room 1"})`. Read it with `ep.resolve_info(id).user_data` or `ep.resolve_info_async(id).get().user_data`. Metadata is UTF-8, limited to 245 bytes, and stays out of tickets. Avoid `=` in its value because Iroh 1.7 reads only the text before that character. All publication modes except `disabled` send configured metadata, even with no eligible addresses. Use `PublishMode::ip_only` to omit relays and custom addresses.

## Relays

Call `ep.use_relay("https://relay.example.org/")` on both endpoints before dialing or accepting. The relay must support `iroh-relay-v3`. This opens a TLS-verified WebSocket, signs the URL-bound challenge and advertises a relay-only ticket. The endpoints still authenticate each other over QUIC. Pass a PEM bundle or DER certificate file as the second argument to use private roots. The default CA file is `/etc/ssl/certs/ca-certificates.crt`.

For automatic operation, configure a list of trusted relays with `ep.set_relays({{"https://relay.example.org/"}})`. The endpoint registers with each reachable relay, advertises the online ones and reconnects after a disconnect. At least one registration must succeed initially. It tries UDP destinations before matching relays from the ticket, in configured order. The relay workers send an Iroh ping every 15 seconds and expect a matching pong within five seconds. A dropped registration or an `EndpointGone` notification from the relay triggers failover to a trusted alternative when available. Supply a private relay's bearer token via `RelayConfig::auth_token`. This goes only in the authenticated HTTPS request. It is never included in tickets. It never connects to arbitrary URLs from a parsed ticket. Call `ep.use_direct()` before connections to return to UDP only.

Use `ep.insert_relay(config)` and `ep.remove_relay(url)` to change registrations while connections are active. Both return the previous configuration when present. Registration happens in the background. Wait for the new URL to appear in `ep.addr().relays` or the relay status events before removing a working relay. A dialer can switch an active stream to a newly trusted relay if the peer advertised it. Removing the last relay on a relay-only endpoint keeps IP addresses private.

Automatic mode negotiates Iroh's QUIC NAT traversal extension. Authenticated peers exchange candidate addresses, send protected path challenges and open a direct path after validation. The original relay path stays available as a backup. For direct connections, the dialer also probes a matching relay for use as a backup. Use `ep.set_external_addresses({{"203.0.113.1", 45678}})` to supply a known mapped address. This shares it with authenticated peers.

To discover a mapped UDP address, pass the relay's QUIC address discovery port in the third field of `RelayConfig`. For example, `ep.set_relays({{"https://relay.example.org/", "/etc/ssl/certs/ca-certificates.crt", 7842}})` runs Iroh QAD over the endpoint socket and verifies the relay name and certificate. `ep.observed_addr()` returns the latest mapping, if available. The endpoint refreshes it periodically and includes it in `ep.addr()` and NAT traversal. On Linux the endpoint subscribes to changes in addresses, routes and links. It refreshes mappings, pings relays and retries direct paths after a change. `ep.network_monitoring()` reports whether this subscription is active. Use `ep.network_change()` to trigger the same checks manually, for example when the NAT changes without a local network event. If the mapping changes and a validated relay is online, active connections retire the old direct path and negotiate a new one. Omit the port to disable discovery. The relay's TCP and UDP addresses must use the same IP and the endpoint socket must match its address family.

Use `ep.add_external_addr(addr)` and `ep.remove_external_addr(addr)` for incremental changes. They return whether the configured list changed. Removing an address never unbinds a socket or suppresses an observation from a relay.

`ep.net_report()` snapshots the active relay registrations, WebSocket ping times and authenticated QAD observations. Each relay reports its own UDP and WebSocket round-trip times in microseconds when available. The preferred relay is the lowest latency sample, using UDP when available for that relay. Dial order still follows your configuration. `global_v4` and `global_v6` are the first observed mappings for each family. `mapping_varies_by_dest_ipv4` and `mapping_varies_by_dest_ipv6` stay empty until at least two services have reported that family. Watch `EventKind::relay_status` for updates.

### HTTP proxies

To tunnel HTTPS through a trusted HTTP CONNECT proxy, set `relay.http_proxy = iroh::Address{"127.0.0.1", 8080}` on a `RelayConfig`. The same field is available on `Pkarr`. Each service uses only its own proxy setting. The proxy sees the destination hostname and port. TLS still verifies the destination and protects the subsequent HTTP or WebSocket exchange. A refused tunnel fails the request. There is no automatic direct fallback.

The proxy must have a numeric IP address and accept unauthenticated HTTP CONNECT. Omit `quic_port` for proxied relays because QAD uses UDP. This setting does not proxy direct QUIC connections or DNS TXT lookups. Use `ep.use_relay(relay)` to keep UDP disabled for incoming and outgoing connections, or `ep.set_relays({relay})` to allow direct UDP.

## Custom transports

Attach a packet transport to a normal endpoint or create an endpoint with no IP sockets.

```cpp
auto ep = iroh::Endpoint::custom_only();
auto link = ep.add_custom_transport({0x8100, "local"});
ep.listen({"example/1"});
auto ticket = ep.addr().ticket();
```

Run the adapter alongside calls to `accept` and `connect`. Forward each `link.take_packet()` to its `peer` using your own datagram service. Feed each received packet into `link.deliver(source, bytes)`. Preserve packet boundaries and source addresses. Application data still travels in authenticated QUIC streams and datagrams. The [native test](tests/custom.cpp) bridges two endpoints in memory. The [C++](tests/peer.cpp) and [Rust](tests/reference/src/custom.rs) peers use a Unix datagram socket pair.

Register one local address per transport ID. IDs are unsigned 64-bit numbers and data is an opaque byte string. Tickets and `addr=` TXT records support custom addresses. `CustomAddr::text()` uses lowercase hex, while `bytes()` prefixes the data with a little-endian ID. Publishing with `PublishMode::all` includes these addresses. Relay-only publication omits them.

The adapter queues hold up to 2048 packets and 2 MiB each. `deliver` returns false if the input queue is full. Inspect `link.stats()` for drops. `take_packet()` uses the endpoint timeout at registration and throws `iroh::Closed` after shutdown and queue drain. `try_take_packet()` provides a nonblocking alternative. Close the endpoint before joining adapter threads.

Dialing tries IP, matching custom addresses, then trusted relays. With multipath, the client can validate up to four additional custom destinations from a ticket. Use `c.open_path(custom_address)` for an explicit probe. Inspect `path.is_custom()`, `path.custom` and `path.local_custom`. The default path preference is IP, then custom, then relay.

## Multiple sockets and migration

On Linux the transport uses UDP segmentation and receive offload when supported. It falls back to individual datagrams otherwise. This changes only endpoint sockets. To disable batching for a particular endpoint, call `ep.set_udp_batching(false)`. `ep.metrics()` reports successful multi-packet sends and receives as `udp_batches_sent` and `udp_batches_received`.

Call `ep.bind_addr({"::1", 0})` on an IPv4 endpoint to add IPv6. Each bind returns its actual local address. `ep.local_addr()` returns the first socket and `ep.bound_sockets()` lists all sockets. Specific binds are included in tickets. Wildcard binds such as `0.0.0.0` and `::` can share the same port. Address discovery uses the first socket matching the relay's IP family.

To advertise addresses from wildcard sockets on Linux, call `ep.set_local_address_discovery(true)`. This can expose private addresses to peers, ticket holders and configured publishers. The endpoint queries the kernel for local addresses and updates them on network changes. If only loopback is available, it uses loopback for local testing. Pass `false` to disable this. Wildcard sockets advertise no interface addresses by default.

Inspect `c.multipath()` and `c.paths()` for negotiated paths, RTT in microseconds and per-path QUIC byte counters. `c.wait_direct()` waits for a validated UDP path. The client can use `c.open_path(address)` to initiate validation of an additional route. To switch source ports or interfaces, call `c.open_path(address, ep.bind_addr(new_local))`. Check the new local and remote address pair appears in `c.paths()` before calling `c.abandon_path(old_id)`. Streams keep their identity across path changes.

The transport tracks late acknowledgments per path in `spurious_retransmissions` and `max_reorder_gap`. After observing reordering, it can wait for late application packets beyond the usual three-packet loss threshold. It never extends this allowance past a gap of 64 packets or a time limit of 9/8 of the larger of the latest and smoothed RTT. Handshake recovery is unchanged.

### Path selection and stream affinity

The default `iroh::PathPolicy::prefer_direct` reserves the relay for fallback. `c.set_path_policy(iroh::PathPolicy::lowest_rtt)` favors the path with the lowest measured RTT, with ten percent hysteresis to avoid switching for small differences. `round_robin` makes all validated paths available. `c.prefer_path(id)` selects a primary path and allows failover. Setting a policy clears the preference.

```cpp
auto stream = c.open_uni();
stream.set_priority(4);
stream.set_affinity(iroh::StreamAffinity::block());
stream.write_all("held until the path is ready");
stream.set_affinity(iroh::StreamAffinity::sticky(path_id));
stream.finish();
stream.wait_sent();
```

A sticky stream uses only that path, including for retransmissions. If the path closes, assign a new path or call `stream.set_affinity(iroh::StreamAffinity::any())`. Blocking also holds FIN and does not recall data already in flight. Writes are bounded, so resume a paused stream before filling its send queue. Priorities use picoquic's 0–255 scale with smaller numbers first. The default is 9.

## Behavior and limits

- Direct QUIC v1 over IPv4 or IPv6. Use a reachable numeric bind address for an advertised ticket. A wildcard address is for binding only. Dialing shares the timeout across matching addresses and retries unreachable or silent addresses. Authentication errors stop the dial.
- TLS 1.3 uses Ed25519 raw public keys for both peers. Connections prefer X25519MLKEM768 and fall back to X25519 for classical peers. Inspect the negotiated result with `connection.hybrid_key_exchange()`. Pass an optional 32-byte seed to keep the same identity across runs. The dialer pins the endpoint ID. The listener can pass an expected ID to `accept` or authorize the verified `remote_id()` before handling data. Exchange tickets using a trusted channel.
- Choose the same ALPN on both sides (1–255 opaque bytes, including embedded NULs). Streams carry arbitrary binary data. Call `finish()` to send FIN. `read()` returns an empty string at FIN. The datagram payload limit is 1150 bytes or less if constrained by the peer.
- One QUIC worker per endpoint and a separate WebSocket worker for each configured relay. Copies of handles share state. Different connections and streams can be used concurrently. Serialize reads with other reads and writes with other writes on the same stream. Closing immediately after writing can discard queued data. Use a request/response protocol or let the recipient close after reading.
- Calls throw `iroh::Error`, including `iroh::Timeout` and `iroh::Closed`. The default wait is 10 seconds. Change it with `ep.set_timeout(milliseconds)`. Use bounded reads and discard the connection on a failed transfer.
- This library implements the Iroh endpoint transport. Blobs, gossip and docs are separate application protocols. Interoperability testing covers the listed features on x86-64 Linux. Other platforms and public network conditions remain unverified.

## Verification

### Full local run

Run `make -j4 verify` from a Git checkout to build the library and run every suite below. Use a separate Rust Iroh checkout for the comparison. To reproduce the tested revision with a new clone, run

```sh
git clone https://github.com/n0-computer/iroh.git ../iroh
git -C ../iroh checkout --detach 8c8b4be4f95fda1309dbd78e74f050322cac2b6f
make -j4 verify IROH_SRC=../iroh
```

If you already have the Rust workspace, pass its path as `IROH_SRC`. The tests leave that checkout alone. In addition to the library build tools, install Python 3.8 or later, Cargo and Rust, the OpenSSL CLI, pkg-config, Clang and Clang++ with compiler-rt, Bubblewrap, util-linux, iproute2 with netem seed support, nftables and sysctl. Use a Linux host with unprivileged user, mount and network namespaces, IPv6 and UDP batching.

Initial setup may fetch pinned dependencies and Cargo crates. The runner copies the current contents of Git-tracked files into a temporary directory, builds from the six pinned Git revisions and runs each stage in a disposable local network. Add new test files to Git before running it. The full run enables the 33-second idle relay test, UDP batching checks and the Rust-to-Rust NAT control. It tests all four client/server combinations on IPv4, IPv6, a sustained 25 GiB workload and five netem seeds.

To run a clean checkout without downloads, set `IROH_TEST_SOURCE_CACHE` to the absolute path of a previous checkout's `build/` directory containing the six dependency repositories. Set `CARGO_NET_OFFLINE=true` with the required crates already cached. This reuses the Git sources and builds new C and C++ binaries.

Each run gets a new directory under `build/verification/` with individual logs, revision and toolchain information in `run.json`, and JSON measurements. A failed stage stops the run and prints the log location. A completed run produces `report.md`. To regenerate it from saved results, run `python3 -B tests/report.py build/verification/<run-directory>` with the directory name printed by the runner. Generated results stay outside Git.

### Individual checks

`make check` runs the native FTLC tests. `make check-consumer` stages an installation in a temporary directory and builds both a single-file debug application and a project with separately compiled client and server files. With Bubblewrap installed, run `IROH_TEST_HIDE_SOURCE=1 make check-consumer` to hide the checkout while building the applications. These checks require no Rust toolchain.

`make test` also requires Python 3, the OpenSSL CLI and Cargo. It builds a Rust peer pinned to Iroh 1.7.0 and runs both connection directions over loopback, checks hybrid-only and classical-only peers, endpoint identities, tickets, session resumption, 0-RTT acceptance and rejection, 1 MiB binary streams, unidirectional streams, datagrams, and rejects mismatched IDs and ALPN. The suite starts a local Rust HTTPS relay, checks certificate rejection, upgrades a relay-only ticket to UDP and checks the byte counters on the direct path. The relay tests keep a stream alive across two Rust relay outages and a silent failure of just one peer’s connection. Set `IROH_TEST_RELAY_IDLE=1` to include a 33-second idle period before the silent failure. The suite also migrates a live stream to a second UDP port or from IPv4 to IPv6, retires the original path and verifies the payload with both implementations. A local HTTPS fixture passes signed DNS data between C++ and Rust `iroh-dns` and checks rejection of an altered signature. No public relays or discovery servers are contacted.

To check a cloned Rust workspace, run `make test-checkout IROH_SRC=../iroh`. This uses Cargo path overrides for the four Iroh crates in an isolated copy of the fixture.

`make test-installed` installs to a temporary prefix, moves it, compares the four installed files with the build and checks the compiler version and paths reported by pkg-config. With the source tree hidden, it compiles external FTLC consumers and runs concurrency, async, direct, relay and discovery tests against the Rust checkout. Use `IROH_TEST_PREFIX="$HOME/.local" make test-installed` to check an existing installation without writing to the prefix. Use `IROH_TEST_PREFIX="$HOME/.local" make -j4 verify` to include both the relocated and existing installations in the same report.

`make test-asan` and `make test-tsan` use independent Clang builds under `build/sanitizers/`. Both run the native tests, Rust checkout interoperability, relay, discovery and two-NAT suites. The first instruments the C++ library and native tests with AddressSanitizer and UndefinedBehaviorSanitizer, and the C dependencies with AddressSanitizer. The second uses ThreadSanitizer throughout the C and C++ build. Use `make build-asan` or `make build-tsan` to compile only.

Run `make bench` for an optimized loopback comparison against the Rust checkout. It tests all four client/server combinations. Each pair uses one authenticated connection, a new bidirectional stream per echo and a byte-for-byte check of every reply. After warmup it reports the median of 50 small round trips and five 8 MiB transfers. Payload throughput counts bytes in both directions over the full request and response time. Process startup, handshake, payload construction and final comparison are outside the timer. To test IPv6 and larger requests use `make bench BENCH_ARGS='--address ::1 --mib 16 --rounds 7'`. These measurements depend on the host and do not predict WAN throughput.

Run `make test-churn` for a longer service test. It keeps one bidirectional stream open while 4,224 distinct clients register with a local Rust relay and exchange requests with the same C++ listener. This takes several minutes.

Run `make test-impaired` for a transfer test with all four client/server combinations under Linux netem. It creates a disposable network namespace with a 10 ms one-way delay, 1 ms jitter and 0.25% configured loss. It checks every echo, verifies that packets actually dropped and reports timings. This requires user and network namespaces, util-linux and iproute2 with netem seed support. Results vary with packet scheduling. Use `IROH_TEST_NETEM_SEEDS=123,234,345 make test-impaired` to report medians across multiple independent runs.

Run `make test-nat` to exercise the cloned Rust workspace with two separate Linux NAT routers, filtered forwarding and a local HTTPS/QAD relay. The test starts with relay-only tickets, checks the translated addresses and direct traffic, and changes the translated port of each C++ peer during a stream. It checks one stream over direct UDP, a temporary relay fallback and restored UDP. It also repeats with UDP blocked from the outset and with cuts after 32, 48, 64, 128 and 256 KiB. The early cuts check that a C++ receiver sending only acknowledgments makes progress before the ordinary five-second keepalive. Other runs disable keepalives on the C++ sender and require a response within a four-second read timeout. Set `IROH_TEST_REFERENCE_BASELINE=1` to add the Rust-to-Rust path loss control.

The NAT test requires unprivileged user and network namespaces, iproute2, nftables and util-linux. It creates only disposable network namespaces and refuses to configure an existing network. It models real kernel packet filtering and address translation locally. Public ISP behavior can differ.

`make test-recovery` runs 100 C++ client to Rust server transfers through the two NATs. It blocks direct UDP after 256 KiB for 50 FTLC and 25 ASan/UBSan transfers. Another 25 FTLC transfers disable keepalives, impose a four-second read timeout and cycle through 128, 192, 256, 144 and 224 KiB cutoffs. Each transfer checks the 1 MiB echo, unidirectional stream, datagrams and relay fallback. Any failure fails the run. There are no retries.

Set `IROH_TEST_RESULTS` to a JSON file path to save measurements from an individual `make test-recovery`, `make bench` or `make test-impaired` run.

The [source pins and patches](tools/sources.sh) and [dependency build](tools/deps.sh) select picoquic, picotls with its bundled minicrypto provider and mlkem-native, libsodium's Ed25519 implementation, BLAKE3 and Mbed TLS. They adapt picoquic for mutual raw public keys and NAT traversal, enable authenticated session tickets in picotls and work around an FTLC indirect-call issue in the picotls declaration. See `build/NOTICES` for bundled dependency notices.
