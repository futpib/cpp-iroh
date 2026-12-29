use iroh::{Endpoint, RelayMode, endpoint::presets};
use iroh_tickets::endpoint::EndpointTicket;
use std::{net::SocketAddr, time::Instant};

const ALPN: &[u8] = b"cpp-iroh/bench/1";

async fn round_trip(c: &iroh::endpoint::Connection, data: &[u8], name: Option<&str>) {
    let start = Instant::now();
    let (mut tx, mut rx) = c.open_bi().await.unwrap();
    tx.write_all(data).await.unwrap();
    tx.finish().unwrap();
    let response = rx.read_to_end(data.len()).await.unwrap();
    let elapsed = start.elapsed().as_nanos();
    assert!(response == data, "incorrect benchmark reply");
    if let Some(name) = name {
        println!("{name} {elapsed}");
    }
}

pub async fn run(args: &[String]) {
    let bytes = args[2].parse::<usize>().unwrap() * 1_048_576;
    let rounds = args[3].parse::<usize>().unwrap();
    let local = SocketAddr::new(args[4].parse().unwrap(), 0);
    let ep = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr(local)
        .unwrap()
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    if args.len() == 5 {
        let local = ep
            .bound_sockets()
            .into_iter()
            .find(|a| a.ip() == local.ip())
            .unwrap();
        println!(
            "{}",
            EndpointTicket::new(iroh::EndpointAddr::new(ep.id()).with_ip_addr(local))
        );
        let c = ep.accept().await.unwrap().await.unwrap();
        for _ in 0..(61 + rounds) {
            let (mut tx, mut rx) = c.accept_bi().await.unwrap();
            let data = rx.read_to_end(bytes).await.unwrap();
            tx.write_all(&data).await.unwrap();
            tx.finish().unwrap();
        }
        c.closed().await;
    } else {
        let ticket: EndpointTicket = args[5].parse().unwrap();
        let c = ep
            .connect(ticket.endpoint_addr().clone(), ALPN)
            .await
            .unwrap();
        let mut payload: Vec<_> = (0..bytes).map(|i| i as u8).collect();
        for i in 0..60 {
            round_trip(&c, &payload[i..i + 64], (i >= 10).then_some("ping")).await;
        }
        round_trip(&c, &payload[..1_048_576], None).await;
        for i in 0..rounds {
            payload[0] = i as u8;
            round_trip(&c, &payload, Some("bulk")).await;
        }
        c.close(0u32.into(), b"");
    }
    ep.close().await;
}
