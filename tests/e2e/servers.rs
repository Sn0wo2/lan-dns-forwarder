use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use http::{Response, StatusCode, header};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    time::sleep,
};
use tokio_rustls::TlsAcceptor;

use crate::common::{Brain, Guard, Mode, Pki, Reaction};

pub struct Dot {
    pub address: SocketAddr,
    pub brain: Arc<Brain>,
    pub connections: Arc<AtomicUsize>,
    _guard: Guard,
}

pub struct Doh {
    pub address: SocketAddr,
    pub brain: Arc<Brain>,
    pub requests: Arc<Mutex<Vec<(String, String, String)>>>,
    pub connections: Arc<AtomicUsize>,
    _guard: Guard,
}

pub struct Socks {
    pub address: SocketAddr,
    pub targets: Arc<Mutex<Vec<String>>>,
    pub down: Arc<AtomicBool>,
    _guard: Guard,
}

pub async fn dot(pki: &Pki, name: &str, answer: Ipv4Addr) -> Dot {
    let brain = Brain::new(answer);
    let acceptor = TlsAcceptor::from(pki.server_config(name, &[]));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let shared = Arc::clone(&brain);
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&connections);
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            if shared.mode() == Mode::Down {
                continue;
            }
            let acceptor = acceptor.clone();
            let brain = Arc::clone(&shared);
            tokio::spawn(async move {
                let born = brain.epoch();
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                while let Ok(length) = tls.read_u16().await {
                    let mut packet = vec![0_u8; usize::from(length)];
                    if tls.read_exact(&mut packet).await.is_err() {
                        return;
                    }
                    match brain.react(&packet, born) {
                        Reaction::Reply(reply) => {
                            let mut frame =
                                u16::try_from(reply.len()).unwrap().to_be_bytes().to_vec();
                            frame.extend_from_slice(&reply);
                            if tls.write_all(&frame).await.is_err() {
                                return;
                            }
                        }
                        Reaction::Silence => {}
                        Reaction::Close => return,
                    }
                }
            });
        }
    });
    Dot {
        address,
        brain,
        connections,
        _guard: Guard(task),
    }
}

pub async fn doh(pki: &Pki, name: &str, answer: Ipv4Addr) -> Doh {
    let brain = Brain::new(answer);
    let requests = Arc::new(Mutex::new(Vec::new()));
    let acceptor = TlsAcceptor::from(pki.server_config(name, &[b"h2"]));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (shared, log) = (Arc::clone(&brain), Arc::clone(&requests));
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&connections);
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            if shared.mode() == Mode::Down {
                continue;
            }
            let acceptor = acceptor.clone();
            let brain = Arc::clone(&shared);
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let born = brain.epoch();
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let Ok(mut connection) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(Ok((request, mut respond))) = connection.accept().await {
                    if brain.mode() == Mode::Down {
                        return;
                    }
                    let brain = Arc::clone(&brain);
                    let log = Arc::clone(&log);
                    tokio::spawn(async move {
                        let (parts, mut body) = request.into_parts();
                        log.lock().unwrap().push((
                            parts.method.to_string(),
                            parts.uri.authority().map_or_default(ToString::to_string),
                            parts.uri.path().to_owned(),
                        ));
                        let mut packet = BytesMut::new();
                        while let Some(Ok(chunk)) = body.data().await {
                            body.flow_control().release_capacity(chunk.len()).ok();
                            packet.extend_from_slice(&chunk);
                        }
                        match brain.react(&packet, born) {
                            Reaction::Reply(reply) => {
                                let response = Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "application/dns-message")
                                    .body(())
                                    .unwrap();
                                if let Ok(mut send) = respond.send_response(response, false) {
                                    send.send_data(Bytes::from(reply), true).ok();
                                }
                            }
                            Reaction::Silence => sleep(Duration::from_secs(30)).await,
                            Reaction::Close => respond.send_reset(h2::Reason::INTERNAL_ERROR),
                        }
                    });
                }
            });
        }
    });
    Doh {
        address,
        brain,
        requests,
        connections,
        _guard: Guard(task),
    }
}

async fn negotiate(stream: &mut TcpStream) -> io::Result<String> {
    let mut head = [0_u8; 2];
    stream.read_exact(&mut head).await?;
    let mut methods = vec![0_u8; usize::from(head[1])];
    stream.read_exact(&mut methods).await?;
    if head[0] != 5 || !methods.contains(&0) {
        return Err(io::Error::other("socks5 without no-auth offered"));
    }
    stream.write_all(&[5, 0]).await?;
    let mut request = [0_u8; 4];
    stream.read_exact(&mut request).await?;
    if request[..2] != [5, 1] {
        return Err(io::Error::other("socks5 command is not CONNECT"));
    }
    let host = match request[3] {
        1 => {
            let mut octets = [0_u8; 4];
            stream.read_exact(&mut octets).await?;
            Ipv4Addr::from(octets).to_string()
        }
        3 => {
            let length = stream.read_u8().await?;
            let mut domain = vec![0_u8; usize::from(length)];
            stream.read_exact(&mut domain).await?;
            String::from_utf8_lossy(&domain).into_owned()
        }
        4 => {
            let mut octets = [0_u8; 16];
            stream.read_exact(&mut octets).await?;
            format!("[{}]", Ipv6Addr::from(octets))
        }
        _ => return Err(io::Error::other("socks5 address type")),
    };
    let port = stream.read_u16().await?;
    Ok(format!("{host}:{port}"))
}

pub async fn socks(relay_to: SocketAddr) -> Socks {
    let targets = Arc::new(Mutex::new(Vec::new()));
    let down = Arc::new(AtomicBool::new(false));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (log, flag) = (Arc::clone(&targets), Arc::clone(&down));
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (log, flag) = (Arc::clone(&log), Arc::clone(&flag));
            tokio::spawn(async move {
                let Ok(target) = negotiate(&mut stream).await else {
                    return;
                };
                log.lock().unwrap().push(target);
                if flag.load(Ordering::SeqCst) {
                    stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok();
                    return;
                }
                let Ok(mut upstream) = TcpStream::connect(relay_to).await else {
                    return;
                };
                if stream
                    .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                    .await
                    .is_ok()
                {
                    copy_bidirectional(&mut stream, &mut upstream).await.ok();
                }
            });
        }
    });
    Socks {
        address,
        targets,
        down,
        _guard: Guard(task),
    }
}
