use std::{
    io,
    os::fd::{FromRawFd, RawFd},
    sync::Arc,
    task::{Context, Poll, ready},
};

use iroh::endpoint::transports::{
    CustomEndpoint, CustomSender, CustomTransport, RecvInfo, Transmit,
};
use iroh_base::CustomAddr;
use tokio::{io::ReadBuf, net::UnixDatagram};

#[derive(Clone, Debug)]
pub struct Pair {
    socket: Arc<UnixDatagram>,
    pub local: CustomAddr,
    peer: CustomAddr,
    addresses: n0_watcher::Watchable<Vec<CustomAddr>>,
}

impl Pair {
    pub fn new(fd: RawFd, server: bool) -> Self {
        // interop.py passes ownership of one end of a datagram socket pair.
        let socket = unsafe { std::os::unix::net::UnixDatagram::from_raw_fd(fd) };
        socket.set_nonblocking(true).unwrap();
        let address =
            |server| CustomAddr::from_parts(0x8100, if server { b"server" } else { b"client" });
        let local = address(server);
        Self {
            socket: Arc::new(UnixDatagram::from_std(socket).unwrap()),
            addresses: n0_watcher::Watchable::new(vec![local.clone()]),
            local,
            peer: address(!server),
        }
    }
}

impl CustomTransport for Pair {
    fn bind(&self) -> io::Result<Box<dyn CustomEndpoint>> {
        Ok(Box::new(self.clone()))
    }
}

impl CustomSender for Pair {
    fn is_valid_send_addr(&self, addr: &CustomAddr) -> bool {
        addr == &self.peer
    }

    fn poll_send(
        &self,
        cx: &mut Context,
        dst: &CustomAddr,
        src: Option<&CustomAddr>,
        packet: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        assert_eq!(dst, &self.peer);
        assert!(src.is_none_or(|s| s == &self.local));
        let sent = ready!(self.socket.poll_send(cx, packet.contents))?;
        assert_eq!(sent, packet.contents.len());
        Poll::Ready(Ok(()))
    }
}

impl CustomEndpoint for Pair {
    fn watch_local_addrs(&self) -> n0_watcher::Direct<Vec<CustomAddr>> {
        self.addresses.watch()
    }

    fn create_sender(&self) -> Arc<dyn CustomSender> {
        Arc::new(self.clone())
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context,
        bufs: &mut [io::IoSliceMut<'_>],
        metas: &mut [noq_udp::RecvMeta],
        infos: &mut [RecvInfo],
    ) -> Poll<io::Result<usize>> {
        let mut bytes = ReadBuf::new(&mut bufs[0]);
        ready!(self.socket.poll_recv(cx, &mut bytes))?;
        metas[0].len = bytes.filled().len();
        metas[0].stride = metas[0].len;
        infos[0] = RecvInfo::new(self.peer.clone(), Some(self.local.clone()));
        Poll::Ready(Ok(1))
    }
}
