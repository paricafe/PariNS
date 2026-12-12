//! DNS datagrams retain their local destination at the listener boundary.
use std::{io, net::SocketAddr};

use tokio::net::UdpSocket;

pub(crate) struct Socket(UdpSocket);

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod packet_info;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use packet_info::ReplySource;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) struct ReplySource;

pub(crate) enum TryRecv {
    Packet(usize, SocketAddr, ReplySource),
    Truncated,
    WouldBlock,
}

impl Socket {
    pub(crate) async fn bind(address: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind(address).await?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        packet_info::enable(&socket, address)?;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        if address.ip().is_unspecified() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "wildcard DNS UDP requires packet-info support; bind a specific local address",
            ));
        }
        Ok(Self(socket))
    }

    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    pub(crate) fn socket(&self) -> &UdpSocket {
        &self.0
    }

    pub(crate) fn try_recv(&self, bytes: &mut [u8]) -> io::Result<TryRecv> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            match packet_info::recv_once(&self.0, bytes) {
                Ok(Some((length, peer, source))) => Ok(TryRecv::Packet(length, peer, source)),
                Ok(None) => Ok(TryRecv::Truncated),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(TryRecv::WouldBlock),
                Err(error) => Err(error),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            match self.0.try_recv_from(bytes) {
                Ok((length, peer)) => Ok(TryRecv::Packet(length, peer, ReplySource)),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(TryRecv::WouldBlock),
                Err(error) => Err(error),
            }
        }
    }

    pub(crate) async fn recv(
        &self,
        bytes: &mut [u8],
    ) -> io::Result<Option<(usize, SocketAddr, ReplySource)>> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            packet_info::recv(&self.0, bytes).await
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let (length, peer) = self.0.recv_from(bytes).await?;
            Ok(Some((length, peer, ReplySource)))
        }
    }

    pub(crate) fn try_reply(
        &self,
        bytes: &[u8],
        peer: SocketAddr,
        source: &ReplySource,
    ) -> io::Result<Option<usize>> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            match packet_info::send_once(&self.0, bytes, peer, source) {
                Ok(sent) => Ok(Some(sent)),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
                Err(error) => Err(error),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = source;
            match self.0.try_send_to(bytes, peer) {
                Ok(sent) => Ok(Some(sent)),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
                Err(error) => Err(error),
            }
        }
    }

    pub(crate) async fn reply(
        &self,
        bytes: &[u8],
        peer: SocketAddr,
        source: ReplySource,
    ) -> io::Result<usize> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            packet_info::send(&self.0, bytes, peer, source).await
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = source;
            self.0.send_to(bytes, peer).await
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::timeout;

    #[tokio::test]
    async fn recv_reports_a_socket_error_without_an_incoming_datagram() {
        let socket = Socket::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.0.connect(peer.local_addr().unwrap()).await.unwrap();
        drop(peer);
        socket.0.send(b"probe").await.unwrap();

        let mut bytes = [0; 64];
        let Err(error) = timeout(Duration::from_secs(2), socket.recv(&mut bytes))
            .await
            .unwrap()
        else {
            panic!("expected a UDP socket error");
        };
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[tokio::test]
    async fn truncated_datagrams_and_cancelled_reads_do_not_corrupt_the_next_reply() {
        for (bind, client_bind, ip) in [
            ("0.0.0.0:0", "127.0.0.1:0", "127.0.0.1"),
            ("[::]:0", "[::1]:0", "::1"),
        ] {
            let socket = Socket::bind(bind.parse().unwrap()).await.unwrap();
            let target =
                SocketAddr::new(ip.parse().unwrap(), socket.0.local_addr().unwrap().port());
            let client = UdpSocket::bind(client_bind).await.unwrap();
            let mut bytes = [0; 4];
            assert!(
                timeout(Duration::from_millis(10), socket.recv(&mut bytes))
                    .await
                    .is_err()
            );
            client.send_to(b"too long", target).await.unwrap();
            assert!(
                timeout(Duration::from_secs(1), socket.recv(&mut bytes))
                    .await
                    .unwrap()
                    .unwrap()
                    .is_none()
            );
            client.send_to(b"next", target).await.unwrap();
            let (length, peer, source) = timeout(Duration::from_secs(1), socket.recv(&mut bytes))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(&bytes[..length], b"next");
            socket.reply(&bytes[..length], peer, source).await.unwrap();
            let (length, source) = timeout(Duration::from_secs(1), client.recv_from(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(source, target);
            assert_eq!(&bytes[..length], b"next");
        }
    }
}
