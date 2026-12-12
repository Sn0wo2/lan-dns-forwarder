use std::{future::Future, io, net::SocketAddr, pin::Pin, time::Duration};

use hickory_net::runtime::{RuntimeProvider, TokioHandle, TokioTime, iocompat::AsyncIoTokioAsStd};
use tokio::net::{TcpStream, UdpSocket};
use tokio_socks::tcp::socks5::Socks5Stream;

#[derive(Clone, Copy, Debug)]
pub struct Connector {
    proxy: Option<SocketAddr>,
}

impl Connector {
    #[must_use]
    pub const fn new(proxy: Option<SocketAddr>) -> Self {
        Self { proxy }
    }
}

impl RuntimeProvider for Connector {
    type Handle = TokioHandle;
    type Timer = TokioTime;
    type Udp = UdpSocket;
    type Tcp = AsyncIoTokioAsStd<TcpStream>;

    fn create_handle(&self) -> Self::Handle {
        TokioHandle::default()
    }

    fn connect_tcp(
        &self,
        server_addr: SocketAddr,
        _bind_addr: Option<SocketAddr>,
        _timeout: Option<Duration>,
    ) -> Pin<Box<dyn Send + Future<Output = io::Result<Self::Tcp>>>> {
        let proxy = self.proxy;
        Box::pin(async move {
            let stream = match proxy {
                None => TcpStream::connect(server_addr).await?,
                Some(proxy) => {
                    let stream = TcpStream::connect(proxy).await?;
                    Socks5Stream::connect_with_socket(stream, server_addr)
                        .await
                        .map_err(io::Error::other)?
                        .into_inner()
                }
            };
            stream.set_nodelay(true)?;
            Ok(AsyncIoTokioAsStd(stream))
        })
    }

    fn bind_udp(
        &self,
        local_addr: SocketAddr,
        _server_addr: SocketAddr,
    ) -> Pin<Box<dyn Send + Future<Output = io::Result<Self::Udp>>>> {
        Box::pin(UdpSocket::bind(local_addr))
    }
}
