use iroh::{Endpoint, EndpointAddr, RelayMode, endpoint::presets};
use iroh_tickets::endpoint::EndpointTicket;
use std::{env, net::SocketAddr, time::Duration};

mod bench;
mod custom;

async fn relay(cert_path: &str) {
    use iroh_relay::server::{
        CertConfig, QuicConfig, RelayConfig, RelayUrls, Server, ServerConfig, TlsConfig,
    };
    let host = env::var("IROH_TEST_RELAY_BIND").unwrap_or_else(|_| "127.0.0.1".into());
    let bind_ip: std::net::IpAddr = host.parse().unwrap();
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), host.clone(), "::1".into()])
            .unwrap();
    let der = cert.cert.der();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let server_config =
        rustls::ServerConfig::builder_with_provider(iroh_relay::tls::default_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der.clone()], key.into())
            .unwrap();
    std::fs::write(cert_path, der.as_ref()).unwrap();
    let mut port = 0;
    loop {
        let socket = if bind_ip.is_ipv6() {
            tokio::net::TcpSocket::new_v6().unwrap()
        } else {
            tokio::net::TcpSocket::new_v4().unwrap()
        };
        socket.set_reuseaddr(true).unwrap();
        socket.bind((bind_ip, port).into()).unwrap();
        let listener = socket.listen(128).unwrap().into_std().unwrap();
        port = listener.local_addr().unwrap().port();
        let name = match bind_ip {
            std::net::IpAddr::V6(ip) => format!("[{ip}]"),
            _ if bind_ip.is_loopback() => "localhost".into(),
            _ => host.clone(),
        };
        let url = format!("https://{name}:{port}/");
        let mut relay = RelayConfig::new((bind_ip, 0));
        relay.tls = Some(
            TlsConfig::from_https_listener(
                listener,
                CertConfig::Manual {
                    server_config: server_config.clone(),
                },
            )
            .unwrap(),
        );
        relay.min_protocol_version = iroh_relay::http::ProtocolVersion::V3;
        let mut urls = vec![url.parse().unwrap()];
        if let Ok(external) = env::var("IROH_TEST_RELAY_PUBLIC") {
            urls.push(external.parse().unwrap());
        }
        relay.relay_urls = Some(RelayUrls::new(urls).unwrap());
        let mut config = ServerConfig::default();
        config.relay = Some(relay);
        config.quic = Some(QuicConfig::new((bind_ip, 0)));
        let server = Server::spawn(config).await.unwrap();
        std::fs::write(
            format!("{cert_path}.port"),
            server.quic_addr().unwrap().port().to_string(),
        )
        .unwrap();
        println!("{url}");
        if env::var_os("IROH_TEST_RESTART").is_none() {
            std::future::pending::<()>().await;
        }
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).unwrap() == 0 {
            return;
        }
        server.shutdown().await.unwrap();
        println!("down");
        if std::io::stdin().read_line(&mut line).unwrap() == 0 {
            return;
        }
    }
}

fn discovery(mode: &str, path: &str) {
    use iroh_dns::{endpoint_info::EndpointInfo, pkarr::SignedPacket};
    let key = iroh::SecretKey::from_bytes(&[0; 32]);
    let addr = EndpointAddr::new(key.public())
        .with_ip_addr("127.0.0.1:33333".parse().unwrap())
        .with_ip_addr("[::1]:8443".parse().unwrap())
        .with_relay_url("https://example.org/".parse().unwrap())
        .with_addrs([
            iroh::TransportAddr::Custom(iroh_base::CustomAddr::from_parts(
                u64::MAX,
                &[0, 255, 128],
            )),
            iroh::TransportAddr::Custom(iroh_base::CustomAddr::from_parts(31, &[61; 33])),
        ]);
    if mode == "publish" {
        let packet = EndpointInfo::from(addr.clone())
            .with_user_data(Some("hello café=42".parse().unwrap()))
            .to_pkarr_signed_packet(&key, 60)
            .unwrap();
        std::fs::write(path, packet.to_relay_payload()).unwrap();
        println!("{} {}", key.public().to_z32(), EndpointTicket::new(addr));
    } else {
        let packet =
            SignedPacket::from_relay_payload(&key.public(), &std::fs::read(path).unwrap()).unwrap();
        let found = EndpointInfo::from_pkarr_signed_packet(&packet).unwrap();
        let (expected, metadata) = match env::args().nth(3) {
            Some(s) => (
                s.parse::<EndpointTicket>().unwrap().endpoint_addr().clone(),
                "auto updated",
            ),
            None => (addr, "hello café"),
        };
        assert_eq!(found.user_data().unwrap().to_string(), metadata);
        assert_eq!(found.into_endpoint_addr(), expected);
    }
}

async fn check_path(c: &iroh::endpoint::Connection, relayed: bool) {
    if env::var_os("IROH_TEST_CUSTOM_FD").is_some() {
        let paths = c.paths();
        assert_eq!(paths.iter().count(), 1);
        assert!(
            paths
                .iter()
                .any(|p| p.remote_addr().is_custom() && p.is_selected())
        );
        return;
    }
    if env::var_os("IROH_TEST_UPGRADE").is_some() && env::var_os("IROH_TEST_BLOCKED").is_none() {
        tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                let paths = c.paths();
                if paths.iter().any(|p| p.is_selected() && !p.is_relay())
                    && paths.iter().any(|p| p.is_relay())
                {
                    eprintln!("Rust selected direct path alongside relay");
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("no direct path");
    } else {
        assert!(
            c.paths()
                .iter()
                .any(|p| p.is_selected() && p.is_relay() == relayed)
        );
    }
}

async fn binding(c: &iroh::endpoint::Connection, serve: bool) {
    let mut value = [0; 32];
    c.export_keying_material(&mut value, b"EXPORTER-Channel-Binding", &[])
        .unwrap();
    if serve {
        let (mut tx, mut rx) = c.accept_bi().await.unwrap();
        assert!(rx.read_to_end(32).await.unwrap() == value);
        tx.write_all(b"ok").await.unwrap();
        tx.finish().unwrap();
        c.closed().await;
    } else {
        let (mut tx, mut rx) = c.open_bi().await.unwrap();
        tx.write_all(&value).await.unwrap();
        tx.finish().unwrap();
        assert_eq!(rx.read_to_end(2).await.unwrap(), b"ok");
        c.close(0u32.into(), b"done");
    }
}

async fn datagrams(c: &iroh::endpoint::Connection, serve: bool) {
    if env::var_os("IROH_TEST_NO_DATAGRAM").is_some() {
        assert_eq!(c.max_datagram_size(), None);
        if serve {
            let (mut tx, mut rx) = c.accept_bi().await.unwrap();
            let data = rx.read_to_end(32).await.unwrap();
            tx.write_all(&data).await.unwrap();
            tx.finish().unwrap();
        } else {
            let (mut tx, mut rx) = c.open_bi().await.unwrap();
            tx.write_all(b"streams").await.unwrap();
            tx.finish().unwrap();
            assert_eq!(rx.read_to_end(32).await.unwrap(), b"streams");
        }
    } else {
        let batch = ["one".into(), "x\0y".into(), "three".into()];
        if !serve {
            assert_eq!(c.send_many_datagrams(&batch).unwrap(), batch.len());
        }
        let mut received = 0;
        let mut out: [_; 3] = std::array::from_fn(|_| Default::default());
        while received < batch.len() {
            received += c.read_many_datagrams(&mut out[received..]).await.unwrap();
        }
        assert_eq!(out, batch);
        if serve {
            assert_eq!(c.send_many_datagrams(&batch).unwrap(), batch.len());
        }
    }
    if serve {
        c.closed().await;
    } else {
        c.close(0u32.into(), b"done");
    }
}

async fn controls(c: &iroh::endpoint::Connection, serve: bool) {
    use iroh::endpoint::{ConnectionError, ReadError};
    if serve {
        let mut stream = c.accept_uni().await.unwrap();
        let mut byte = [0];
        stream.read_exact(&mut byte).await.unwrap();
        assert_eq!(&byte, b"s");
        stream.stop(57u32.into()).unwrap();
        let mut reset = c.accept_uni().await.unwrap();
        assert!(
            matches!(reset.read(&mut byte).await, Err(ReadError::Reset(code)) if code == 4242u32.into())
        );
        let mut next = c.accept_uni().await.unwrap();
        assert_eq!(next.read_to_end(2).await.unwrap(), b"ok");
        c.send_datagram(b"done".to_vec().into()).unwrap();
        assert!(
            matches!(c.closed().await, ConnectionError::ApplicationClosed(e)
             if e.error_code == 65537u32.into() && e.reason.as_ref() == b"test\0complete")
        );
    } else {
        let mut stream = c.open_uni().await.unwrap();
        stream.write_all(b"s").await.unwrap();
        assert_eq!(stream.stopped().await.unwrap(), Some(57u32.into()));
        c.open_uni().await.unwrap().reset(4242u32.into()).unwrap();
        let mut next = c.open_uni().await.unwrap();
        next.write_all(b"ok").await.unwrap();
        next.finish().unwrap();
        assert_eq!(c.read_datagram().await.unwrap().as_ref(), b"done");
        c.close(65537u32.into(), b"test\0complete");
    }
}

async fn sessions(ep: &Endpoint, args: &[String], alpn: &[u8]) {
    use iroh::endpoint::ZeroRttStatus;
    let mut peer = None;
    for round in 0..3 {
        let msg = format!("request {round}");
        let reject = round == 2 && env::var_os("IROH_TEST_CLEAR").is_some();
        let c = if args[1] == "serve" {
            let incoming = ep.accept().await.unwrap().accept().unwrap().into_0rtt();
            let (mut tx, mut rx) = incoming.accept_bi().await.unwrap();
            let c = incoming.handshake_completed().await.unwrap();
            eprintln!("Rust round {round}, incoming 0-RTT={}", rx.is_0rtt());
            assert_eq!(rx.read_to_end(64).await.unwrap(), msg.as_bytes());
            tx.write_all(msg.as_bytes()).await.unwrap();
            tx.finish().unwrap();
            c
        } else {
            let remote: EndpointTicket = args[4].parse().unwrap();
            let connecting = ep
                .connect_with_opts(remote.endpoint_addr().clone(), alpn, Default::default())
                .await
                .unwrap();
            let (conn, mut rx) = match connecting.into_0rtt() {
                Err(connecting) => {
                    assert_eq!(round, 0);
                    let conn = connecting.await.unwrap();
                    let (mut tx, rx) = conn.open_bi().await.unwrap();
                    tx.write_all(msg.as_bytes()).await.unwrap();
                    tx.finish().unwrap();
                    (conn, rx)
                }
                Ok(early) => {
                    assert!(round > 0);
                    let (mut tx, rx) = early.open_bi().await.unwrap();
                    tx.write_all(msg.as_bytes()).await.unwrap();
                    tx.finish().unwrap();
                    match early.handshake_completed().await.unwrap() {
                        ZeroRttStatus::Accepted(conn) => {
                            assert!(!reject);
                            eprintln!("Rust 0-RTT accepted");
                            (conn, rx)
                        }
                        ZeroRttStatus::Rejected(conn) => {
                            assert!(reject);
                            eprintln!("Rust 0-RTT rejected, retrying");
                            let (mut tx, rx) = conn.open_bi().await.unwrap();
                            tx.write_all(msg.as_bytes()).await.unwrap();
                            tx.finish().unwrap();
                            (conn, rx)
                        }
                    }
                }
            };
            assert_eq!(rx.read_to_end(64).await.unwrap(), msg.as_bytes());
            conn
        };
        if peer.is_none() {
            println!("peer {}", c.remote_id());
            peer = Some(c.remote_id());
        }
        assert_eq!(Some(c.remote_id()), peer);
        assert_eq!(c.alpn(), alpn);
        if args[1] == "serve" {
            c.closed().await;
        } else {
            c.close(0u32.into(), b"done");
        }
    }
}

#[tokio::main]
async fn main() {
    if let Ok(filter) = env::var("IROH_TEST_LOG") {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(std::io::stderr)
            .init();
    }
    let args: Vec<_> = env::args().collect();
    if args[1] == "defaults" {
        println!("{}", iroh::address_lookup::N0_DNS_PKARR_RELAY_PROD);
        let relays = iroh::defaults::prod::default_relay_map();
        for relay in relays.relays::<Vec<_>>() {
            println!(
                "{} {}",
                relay.url.signature_canonical().unwrap(),
                relay.quic.as_ref().unwrap().port
            );
        }
        return;
    }
    if args[1] == "bench" {
        return bench::run(&args).await;
    }
    if matches!(args[1].as_str(), "publish" | "resolve") {
        return discovery(&args[1], &args[2]);
    }
    if args[1] == "relay" {
        return relay(&args[2]).await;
    }
    let alpn: &[u8] = if env::var_os("IROH_TEST_BINARY").is_some() {
        b"iroh\0example\xff"
    } else {
        args[2].as_bytes()
    };
    let addr: SocketAddr = args[3].parse().unwrap();
    let url = env::var("IROH_TEST_RELAY")
        .ok()
        .map(|v| v.parse::<iroh::RelayUrl>().unwrap());
    let relayed = url.is_some();
    let mut builder = Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Disabled);
    let mut provider = std::sync::Arc::unwrap_or_clone(iroh::tls::default_provider());
    let group = if env::var_os("IROH_TEST_CLASSICAL").is_some() {
        "X25519"
    } else {
        "X25519MLKEM768"
    };
    provider
        .kx_groups
        .retain(|g| format!("{:?}", g.name()) == group);
    assert!(!provider.kx_groups.is_empty());
    builder = builder.crypto_provider(std::sync::Arc::new(provider));
    if let Some(url) = &url {
        let cert = std::fs::read(env::var("IROH_TEST_CA").unwrap()).unwrap();
        let quic = env::var("IROH_TEST_QAD_PORT")
            .ok()
            .map(|v| iroh_relay::RelayQuicConfig::new(v.parse().unwrap()));
        let relay = iroh::RelayConfig::new(url.clone(), quic);
        builder = builder
            .ca_tls_config(iroh_relay::tls::CaTlsConfig::custom_roots([cert.into()]))
            .relay_mode(RelayMode::Custom(iroh::RelayMap::from_iter([relay])));
    }
    if env::var_os("IROH_TEST_DUAL").is_some() {
        builder = builder
            .bind_addr("[::1]:0".parse::<SocketAddr>().unwrap())
            .unwrap();
    }
    let custom = env::var("IROH_TEST_CUSTOM_FD")
        .ok()
        .map(|s| std::sync::Arc::new(custom::Pair::new(s.parse().unwrap(), args[1] == "serve")));
    builder = if let Some(pair) = &custom {
        builder
            .clear_ip_transports()
            .add_custom_transport(pair.clone())
    } else {
        builder.bind_addr(addr).unwrap()
    };
    let ep = builder.alpns(vec![alpn.to_vec()]).bind().await.unwrap();
    let bound = if custom.is_some() {
        assert!(ep.bound_sockets().is_empty());
        addr
    } else {
        ep.bound_sockets()
            .into_iter()
            .find(|a| a.ip() == addr.ip())
            .unwrap()
    };
    let mut address = EndpointAddr::new(ep.id());
    if env::var_os("IROH_TEST_DUAL").is_some() {
        let v6 = ep
            .bound_sockets()
            .into_iter()
            .find(|a| a.is_ipv6() && a.ip().is_loopback())
            .unwrap();
        address = address.with_ip_addr(v6);
    }
    let ticket = EndpointTicket::new(if let Some(pair) = custom {
        address.with_addrs([iroh::TransportAddr::Custom(pair.local.clone())])
    } else if let Some(url) = url {
        tokio::time::timeout(Duration::from_secs(8), ep.online())
            .await
            .unwrap();
        let addr = address.with_relay_url(url);
        if env::var_os("IROH_TEST_DIRECT_FIRST").is_some() {
            addr.with_ip_addr(bound)
        } else {
            addr
        }
    } else {
        address.with_ip_addr(bound)
    });
    println!("{} {} {}", ep.id(), bound.port(), ticket);
    if env::var_os("IROH_TEST_SESSIONS").is_some() {
        tokio::time::timeout(Duration::from_secs(15), sessions(&ep, &args, alpn))
            .await
            .unwrap();
        ep.close().await;
        return;
    }
    let deadline = if env::var_os("IROH_TEST_LOSS").is_some() {
        45
    } else {
        15
    };
    tokio::time::timeout(Duration::from_secs(deadline), async {
        if args[1] == "serve" {
            let c = ep.accept().await.unwrap().await.unwrap();
            println!("peer {}", c.remote_id());
            assert_eq!(c.alpn(), alpn);
            check_path(&c, relayed).await;
            if env::var_os("IROH_TEST_BINDING").is_some() {
                return binding(&c, true).await;
            }
            if env::var_os("IROH_TEST_DATAGRAMS").is_some() {
                return datagrams(&c, true).await;
            }
            if env::var_os("IROH_TEST_CONTROL").is_some() {
                return controls(&c, true).await;
            }
            let (mut tx, mut rx) = c.accept_bi().await.unwrap();
            if env::var_os("IROH_TEST_SPLIT").is_some() {
                let mut first = [0; 1024];
                rx.read_exact(&mut first).await.unwrap();
                tx.write_all(&first).await.unwrap();
                if env::var_os("IROH_TEST_RESTORE").is_some() {
                    rx.read_exact(&mut first).await.unwrap();
                    tx.write_all(&first).await.unwrap();
                }
            }
            let data = rx.read_to_end(4 << 20).await.unwrap();
            tx.write_all(&data).await.unwrap();
            tx.finish().unwrap();
            {
                let mut rx = c.accept_uni().await.unwrap();
                let data = rx.read_to_end(4096).await.unwrap();
                let mut tx = c.open_uni().await.unwrap();
                tx.write_all(&data).await.unwrap();
                tx.finish().unwrap();
                let data = c.read_datagram().await.unwrap();
                c.send_datagram(data).unwrap();
            }
            c.closed().await;
        } else {
            let remote: EndpointTicket = args[4].parse().unwrap();
            assert_eq!(remote.to_string(), args[4]);
            let addr = remote.endpoint_addr().clone();
            let c = if env::var_os("IROH_TEST_ALPN_FALLBACK").is_some() {
                let opts = iroh::endpoint::ConnectOptions::new()
                    .with_additional_alpns(vec![alpn.to_vec()]);
                ep.connect_with_opts(addr, b"unsupported", opts)
                    .await
                    .unwrap()
                    .await
                    .unwrap()
            } else {
                ep.connect(addr, alpn).await.unwrap()
            };
            println!("peer {}", c.remote_id());
            assert_eq!(c.alpn(), alpn);
            check_path(&c, relayed).await;
            if env::var_os("IROH_TEST_BINDING").is_some() {
                return binding(&c, false).await;
            }
            if env::var_os("IROH_TEST_DATAGRAMS").is_some() {
                return datagrams(&c, false).await;
            }
            if env::var_os("IROH_TEST_CONTROL").is_some() {
                return controls(&c, false).await;
            }
            let (mut tx, mut rx) = c.open_bi().await.unwrap();
            let data: Vec<u8> = (0..1_048_576).map(|i| i as u8).collect();
            let mut remaining = &data[..];
            if env::var_os("IROH_TEST_SPLIT").is_some() {
                tx.write_all(&data[..1024]).await.unwrap();
                let mut first = [0; 1024];
                rx.read_exact(&mut first).await.unwrap();
                assert_eq!(&first, &data[..1024]);
                remaining = &data[1024..];
            }
            tx.write_all(remaining).await.unwrap();
            tx.finish().unwrap();
            assert_eq!(rx.read_to_end(data.len()).await.unwrap(), remaining);
            let mut tx = c.open_uni().await.unwrap();
            tx.write_all(b"uni\0stream").await.unwrap();
            tx.finish().unwrap();
            let mut rx = c.accept_uni().await.unwrap();
            assert_eq!(rx.read_to_end(10).await.unwrap(), b"uni\0stream");
            c.send_datagram(b"datagram".to_vec().into()).unwrap();
            assert_eq!(c.read_datagram().await.unwrap().as_ref(), b"datagram");
            c.close(0u32.into(), b"done");
        }
    })
    .await
    .unwrap();
    ep.close().await;
}
