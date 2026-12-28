use iroh::{Endpoint, EndpointAddr, RelayMode, endpoint::presets};
use iroh_tickets::endpoint::EndpointTicket;
use std::{env, net::SocketAddr, time::Duration};

#[tokio::main]
async fn main() {
    let args: Vec<_> = env::args().collect();
    let alpn = args[2].as_bytes();
    let addr: SocketAddr = args[3].parse().unwrap();
    let ep = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .bind_addr(addr)
        .unwrap()
        .alpns(vec![alpn.to_vec()])
        .bind()
        .await
        .unwrap();
    let bound = ep
        .bound_sockets()
        .into_iter()
        .find(|a| a.ip() == addr.ip())
        .unwrap();
    let ticket = EndpointTicket::new(EndpointAddr::new(ep.id()).with_ip_addr(bound));
    println!("{} {} {}", ep.id(), bound.port(), ticket);
    tokio::time::timeout(Duration::from_secs(15), async {
        if args[1] == "serve" {
            let c = ep.accept().await.unwrap().await.unwrap();
            println!("peer {}", c.remote_id());
            assert_eq!(c.alpn(), alpn);
            let (mut tx, mut rx) = c.accept_bi().await.unwrap();
            let data = rx.read_to_end(4 << 20).await.unwrap();
            tx.write_all(&data).await.unwrap();
            tx.finish().unwrap();
            if args.len() > 4 {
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
            let c = ep
                .connect(remote.endpoint_addr().clone(), alpn)
                .await
                .unwrap();
            println!("peer {}", c.remote_id());
            assert_eq!(c.alpn(), alpn);
            let (mut tx, mut rx) = c.open_bi().await.unwrap();
            let data: Vec<u8> = (0..1_048_576).map(|i| i as u8).collect();
            tx.write_all(&data).await.unwrap();
            tx.finish().unwrap();
            assert_eq!(rx.read_to_end(data.len()).await.unwrap(), data);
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
