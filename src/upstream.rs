use std::{
    fmt,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{anyhow, bail};
use hickory_net::{
    DnsHandle, DnsMultiplexer, NetError,
    h2::HttpsClientStream,
    tls::tls_client_connect,
    xfer::{DnsExchange, FirstAnswer},
};
use hickory_proto::op::{DnsRequest, DnsRequestOptions, Message};
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use tokio::{
    sync::Mutex,
    task::JoinHandle,
    time::{Instant, timeout},
};

use crate::{
    config::{self, Kind},
    connector::Connector,
};

const NEGATIVE_TTL: Duration = Duration::from_secs(1);
const DEFAULT_DOH_PATH: &str = "/dns-query";
const MAX_ACTIVE: usize = 256;

struct Conn {
    exchange: DnsExchange<Connector>,
    driver: JoinHandle<()>,
    responses: AtomicU64,
}

#[derive(Default)]
enum Slot {
    #[default]
    Empty,
    Connected(Arc<Conn>),
    Failed(Instant, String),
}

pub struct Upstream {
    kind: Kind,
    address: SocketAddr,
    server_name: Arc<str>,
    path: Arc<str>,
    connector: Connector,
    tls: Arc<ClientConfig>,
    connect_timeout: Duration,
    query_timeout: Duration,
    slot: Mutex<Slot>,
}

impl fmt::Debug for Upstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Upstream")
            .field("kind", &self.kind)
            .field("address", &self.address)
            .field("server_name", &self.server_name)
            .finish_non_exhaustive()
    }
}

impl Upstream {
    #[must_use]
    pub fn new(spec: &config::Upstream, tls: Arc<ClientConfig>, limits: &config::Limits) -> Self {
        Self {
            kind: spec.kind,
            address: spec.address,
            server_name: spec.server_name.as_str().into(),
            path: spec.path.as_deref().unwrap_or(DEFAULT_DOH_PATH).into(),
            connector: Connector::new(spec.socks5),
            tls,
            connect_timeout: Duration::from_millis(limits.connect_timeout_ms),
            query_timeout: Duration::from_millis(limits.query_timeout_ms),
            slot: Mutex::default(),
        }
    }

    pub async fn exchange(&self, query: Message) -> anyhow::Result<Message> {
        self.probe(query, self.query_timeout).await
    }

    pub async fn probe(&self, query: Message, within: Duration) -> anyhow::Result<Message> {
        let conn = self.connection().await?;
        let generation = conn.responses.load(Ordering::Relaxed);
        let request = DnsRequest::new(query, DnsRequestOptions::default());
        let timed_out = match timeout(within, conn.exchange.send(request).first_answer()).await {
            Ok(Ok(response)) => {
                conn.responses.fetch_add(1, Ordering::Relaxed);
                return Ok(response.into_message());
            }
            Ok(Err(NetError::Timeout)) | Err(_) => anyhow!("query to {} timed out", self.address),
            Ok(Err(error)) => {
                return Err(
                    anyhow::Error::from(error).context(format!("query to {} failed", self.address))
                );
            }
        };
        if conn.responses.load(Ordering::Relaxed) == generation {
            let mut slot = self.slot.lock().await;
            if let Slot::Connected(current) = &*slot
                && Arc::ptr_eq(current, &conn)
                && conn.responses.load(Ordering::Relaxed) == generation
            {
                *slot = Slot::Empty;
            }
        }
        Err(timed_out)
    }

    async fn connection(&self) -> anyhow::Result<Arc<Conn>> {
        let mut slot = self.slot.lock().await;
        match &*slot {
            Slot::Connected(conn) if !conn.driver.is_finished() => return Ok(Arc::clone(conn)),
            Slot::Failed(at, reason) if at.elapsed() < NEGATIVE_TTL => {
                bail!("{} is unavailable: {reason}", self.address);
            }
            _ => *slot = Slot::Empty,
        }
        match timeout(self.connect_timeout, self.connect())
            .await
            .unwrap_or_else(|_| Err(anyhow!("connect timed out")))
        {
            Ok(conn) => {
                let conn = Arc::new(conn);
                *slot = Slot::Connected(Arc::clone(&conn));
                Ok(conn)
            }
            Err(error) => {
                *slot = Slot::Failed(Instant::now(), format!("{error:#}"));
                Err(error.context(format!("cannot connect to {}", self.address)))
            }
        }
    }

    async fn connect(&self) -> anyhow::Result<Conn> {
        let (exchange, driver) = match self.kind {
            Kind::Doh => {
                let stream = HttpsClientStream::builder(Arc::clone(&self.tls), self.connector)
                    .build(
                        self.address,
                        Arc::clone(&self.server_name),
                        Arc::clone(&self.path),
                    )
                    .await?;
                let (exchange, background) = DnsExchange::<Connector>::from_stream(stream);
                (exchange, tokio::spawn(background))
            }
            Kind::Dot => {
                let (connecting, sender) = tls_client_connect(
                    self.address,
                    ServerName::try_from(self.server_name.to_string())?,
                    Arc::clone(&self.tls),
                    self.connector,
                );
                let multiplexer = DnsMultiplexer::new(connecting.await?, sender)
                    .with_timeout(self.query_timeout)
                    .with_max_active_requests(MAX_ACTIVE);
                let (exchange, background) = DnsExchange::<Connector>::from_stream(multiplexer);
                (exchange, tokio::spawn(background))
            }
        };
        Ok(Conn {
            exchange,
            driver,
            responses: AtomicU64::new(0),
        })
    }
}
