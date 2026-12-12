use std::{convert::Infallible, io, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, bail, ensure};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt, stream::FuturesUnordered};
use hickory_proto::{
    op::{Message, Query, ResponseCode},
    rr::{Name, RecordType, rdata::opt::ClientSubnet},
};
use rustls::ClientConfig;
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Semaphore, watch},
    task::JoinSet,
    time::{MissedTickBehavior, interval, sleep, timeout},
};
use tokio_util::codec::{FramedRead, FramedWrite, LengthDelimitedCodec};
use tracing::{debug, info, warn};

use crate::{
    config::{self, Config},
    dns::ClientQuery,
    health::{Health, Selected},
    upstream::Upstream,
};

const UDP_BUFFER: usize = 65_535;
const MAX_QUERY: usize = 4096;
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

#[derive(Debug)]
pub struct Forwarder {
    name: String,
    ecs: ClientSubnet,
    primary: Upstream,
    backup: Upstream,
    selected: watch::Sender<Selected>,
    probe_name: Name,
    health: config::Health,
    limits: config::Limits,
}

impl Forwarder {
    pub fn new(
        listener: &config::Listener,
        config: &Config,
        tls: &Arc<ClientConfig>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            name: listener.name.clone(),
            ecs: ClientSubnet::from(listener.ecs.trunc()),
            primary: Upstream::new(
                listener.primary.as_ref().unwrap_or(&config.primary),
                Arc::clone(tls),
                &config.limits,
            ),
            backup: Upstream::new(
                listener.backup.as_ref().unwrap_or(&config.backup),
                Arc::clone(tls),
                &config.limits,
            ),
            selected: watch::Sender::new(Selected::Primary),
            probe_name: Name::from_ascii(&config.health.qname)
                .context("invalid health probe name")?,
            health: config.health.clone(),
            limits: config.limits.clone(),
        })
    }

    #[must_use]
    pub fn selected(&self) -> Selected {
        *self.selected.borrow()
    }

    pub async fn handle(&self, packet: &[u8], udp: bool) -> Option<Vec<u8>> {
        let query = match ClientQuery::parse(packet, self.limits.udp_payload) {
            Ok(query) => query,
            Err(reply) => return reply,
        };
        let selected = self.selected();
        let upstream = match selected {
            Selected::Primary => &self.primary,
            Selected::Backup => &self.backup,
        };
        let answer = match upstream
            .exchange(query.upstream_message(self.ecs))
            .await
            .and_then(|response| query.reply(response))
        {
            Ok(answer) => answer,
            Err(error) => {
                debug!(listener = %self.name, upstream = %selected, "query failed: {error:#}");
                query.error(ResponseCode::ServFail)
            }
        };
        query
            .wire(&answer, udp)
            .or_else(|_| query.wire(&query.error(ResponseCode::ServFail), udp))
            .ok()
    }

    pub async fn probe(&self) -> bool {
        let mut message = Message::query();
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(self.probe_name.clone(), RecordType::A));
        let client = ClientQuery::new(&message, self.limits.udp_payload);
        let outcome = async {
            let response = self
                .primary
                .probe(
                    client.upstream_message(self.ecs),
                    Duration::from_millis(self.health.timeout_ms),
                )
                .await?;
            let reply = client.reply(response)?;
            ensure!(
                reply.metadata.response_code == ResponseCode::NoError && !reply.answers.is_empty(),
                "unexpected answer: {} with {} records",
                reply.metadata.response_code,
                reply.answers.len()
            );
            anyhow::Ok(())
        }
        .await;
        match outcome {
            Ok(()) => true,
            Err(error) => {
                debug!(listener = %self.name, "probe failed: {error:#}");
                false
            }
        }
    }

    pub async fn watch_health(&self) {
        let mut health = Health::new(self.health.fail_threshold, self.health.success_threshold);
        let mut ticker = interval(Duration::from_millis(self.health.interval_ms));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let healthy = self.probe().await;
            if let Some(next) = health.record(healthy) {
                self.selected.send_replace(next);
                info!(listener = %self.name, upstream = %next, "upstream selection changed");
            }
        }
    }

    pub async fn serve_udp(&self, socket: UdpSocket) {
        let mut buffer = vec![0_u8; UDP_BUFFER];
        let mut inflight = FuturesUnordered::new();
        loop {
            tokio::select! {
                received = socket.recv_from(&mut buffer) => match received {
                    Ok((length, peer)) if length <= MAX_QUERY && inflight.len() < self.limits.udp_inflight => {
                        let packet = buffer.get(..length).unwrap_or_default().to_vec();
                        inflight.push(async move { (peer, self.handle(&packet, true).await) });
                    }
                    Ok((length, peer)) => debug!(listener = %self.name, %peer, length, "dropped query: oversized or too many in flight"),
                    Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
                    Err(error) => {
                        warn!(listener = %self.name, "udp receive failed: {error}");
                        sleep(ACCEPT_BACKOFF).await;
                    }
                },
                Some((peer, reply)) = inflight.next(), if !inflight.is_empty() => {
                    if let Some(reply) = reply
                        && let Err(error) = socket.send_to(&reply, peer).await
                    {
                        debug!(listener = %self.name, %peer, "udp send failed: {error}");
                    }
                }
            }
        }
    }

    pub async fn serve_tcp(self: &Arc<Self>, listener: TcpListener) {
        let permits = Arc::new(Semaphore::new(self.limits.tcp_connections));
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                        debug!(listener = %self.name, %peer, "refused connection: too many open");
                        continue;
                    };
                    let this = Arc::clone(self);
                    tokio::spawn(async move {
                        this.serve_stream(stream).await;
                        drop(permit);
                    });
                }
                Err(error) => {
                    warn!(listener = %self.name, "tcp accept failed: {error}");
                    sleep(ACCEPT_BACKOFF).await;
                }
            }
        }
    }

    pub async fn serve_stream(&self, stream: TcpStream) {
        if let Err(error) = stream.set_nodelay(true) {
            debug!(listener = %self.name, "cannot disable nagle: {error}");
        }
        let idle = Duration::from_millis(self.limits.tcp_idle_ms);
        let (reader, writer) = stream.into_split();
        let mut frames = FramedRead::new(
            reader,
            LengthDelimitedCodec::builder()
                .length_field_length(2)
                .max_frame_length(MAX_QUERY)
                .new_codec(),
        );
        let mut sink = FramedWrite::new(
            writer,
            LengthDelimitedCodec::builder()
                .length_field_length(2)
                .max_frame_length(usize::from(u16::MAX))
                .new_codec(),
        );
        let mut inflight = FuturesUnordered::new();
        let mut reading = true;
        while reading || !inflight.is_empty() {
            tokio::select! {
                frame = frames.next(), if reading && inflight.len() < self.limits.tcp_pipeline => match frame {
                    Some(Ok(packet)) => inflight.push(async move { self.handle(&packet, false).await }),
                    _ => reading = false,
                },
                Some(reply) = inflight.next(), if !inflight.is_empty() => {
                    if let Some(reply) = reply
                        && !matches!(timeout(idle, sink.send(Bytes::from(reply))).await, Ok(Ok(())))
                    {
                        return;
                    }
                }
                () = sleep(idle), if inflight.is_empty() => return,
            }
        }
    }
}

#[derive(Debug)]
pub struct Server {
    listeners: Vec<(Arc<Forwarder>, TcpListener, UdpSocket)>,
}

impl Server {
    pub async fn bind(config: &Config, tls: &Arc<ClientConfig>) -> anyhow::Result<Self> {
        let mut listeners = Vec::new();
        for spec in &config.listeners {
            let tcp = TcpListener::bind(spec.bind)
                .await
                .with_context(|| format!("cannot bind tcp {}", spec.bind))?;
            let address = tcp.local_addr()?;
            let udp = UdpSocket::bind(address)
                .await
                .with_context(|| format!("cannot bind udp {address}"))?;
            info!(listener = %spec.name, %address, ecs = %spec.ecs, "listening");
            listeners.push((Arc::new(Forwarder::new(spec, config, tls)?), tcp, udp));
        }
        Ok(Self { listeners })
    }

    pub fn addresses(&self) -> anyhow::Result<Vec<SocketAddr>> {
        self.listeners
            .iter()
            .map(|(_, tcp, _)| tcp.local_addr().map_err(Into::into))
            .collect()
    }

    pub async fn run(self) -> anyhow::Result<Infallible> {
        let mut tasks = JoinSet::new();
        for (forwarder, tcp, udp) in self.listeners {
            let health = Arc::clone(&forwarder);
            tasks.spawn(async move { health.watch_health().await });
            let datagrams = Arc::clone(&forwarder);
            tasks.spawn(async move { datagrams.serve_udp(udp).await });
            tasks.spawn(async move { forwarder.serve_tcp(tcp).await });
        }
        tasks.join_next().await.transpose()?;
        bail!("a listener task stopped unexpectedly")
    }
}
