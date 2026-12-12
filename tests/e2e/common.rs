use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use hickory_proto::{
    op::{Edns, Message, MessageType, OpCode, Query},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{
            A,
            opt::{ClientSubnet, EdnsOption},
        },
    },
};
use lan_dns_forwarder::{config::Config, server::Server, tls};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustls::{ServerConfig, crypto::ring};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    task::JoinHandle,
    time::timeout,
};

use crate::servers;

pub const PINNED_DOH: &str = "203.0.113.1:443";

pub struct Guard(pub JoinHandle<()>);

impl Drop for Guard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub struct Pki {
    issuer: Issuer<'static, KeyPair>,
    ca: CertificateDer<'static>,
}

impl Pki {
    pub fn new() -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "lan-dns-forwarder test ca");
        let ca = params.self_signed(&key).unwrap().der().clone();
        Self {
            issuer: Issuer::new(params, key),
            ca,
        }
    }

    pub fn ca(&self) -> CertificateDer<'static> {
        self.ca.clone()
    }

    pub fn server_config(&self, name: &str, alpn: &[&[u8]]) -> Arc<ServerConfig> {
        let key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec![name.to_owned()])
            .unwrap()
            .signed_by(&key, &self.issuer)
            .unwrap();
        let mut config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
        config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
        Arc::new(config)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Normal,
    Silent,
    Garbage,
    WrongQuestion,
    Down,
}

pub enum Reaction {
    Reply(Vec<u8>),
    Silence,
    Close,
}

pub struct Brain {
    pub answer: Ipv4Addr,
    pub seen: Mutex<Vec<Message>>,
    mode: Mutex<Mode>,
    blocked: Mutex<Option<IpAddr>>,
    epoch: AtomicUsize,
}

impl Brain {
    pub fn new(answer: Ipv4Addr) -> Arc<Self> {
        Arc::new(Self {
            answer,
            seen: Mutex::default(),
            mode: Mutex::new(Mode::Normal),
            blocked: Mutex::new(None),
            epoch: AtomicUsize::new(0),
        })
    }

    pub fn set_mode(&self, mode: Mode) {
        *self.mode.lock().unwrap() = mode;
    }

    pub fn block_ecs(&self, address: Option<IpAddr>) {
        *self.blocked.lock().unwrap() = address;
    }

    pub fn epoch(&self) -> usize {
        self.epoch.load(Ordering::SeqCst)
    }

    pub fn stall_open_connections(&self) {
        self.epoch.fetch_add(1, Ordering::SeqCst);
    }

    pub fn mode(&self) -> Mode {
        *self.mode.lock().unwrap()
    }

    pub fn seen(&self) -> Vec<Message> {
        self.seen.lock().unwrap().clone()
    }

    pub fn react(&self, packet: &[u8], born: usize) -> Reaction {
        if self.epoch() != born {
            return Reaction::Silence;
        }
        match self.mode() {
            Mode::Down => return Reaction::Close,
            Mode::Silent => return Reaction::Silence,
            Mode::Garbage => return Reaction::Reply(vec![0xde, 0xad, 0xbe, 0xef, 0x00]),
            Mode::Normal | Mode::WrongQuestion => {}
        }
        let request = Message::from_vec(packet).expect("upstream received a malformed query");
        if let Some(blocked) = *self.blocked.lock().unwrap()
            && subnets(&request)
                .iter()
                .any(|(address, ..)| *address == blocked)
        {
            return Reaction::Close;
        }
        self.seen.lock().unwrap().push(request.clone());

        let question = request.queries[0].clone();
        if question.name().to_ascii().starts_with("stall") {
            return Reaction::Silence;
        }
        let mut response = Message::response(request.metadata.id, OpCode::Query);
        response.metadata.recursion_desired = request.metadata.recursion_desired;
        response.metadata.recursion_available = true;
        let name = if self.mode() == Mode::WrongQuestion {
            Name::from_ascii("elsewhere.test.").unwrap()
        } else {
            question.name().clone()
        };
        response.add_query(Query::query(name, question.query_type()));
        let records: u8 = if question.name().to_ascii().starts_with("big") {
            120
        } else {
            1
        };
        if question.query_type() == RecordType::A {
            for index in 0..records {
                let octets = self.answer.octets();
                response.add_answer(Record::from_rdata(
                    question.name().clone(),
                    60,
                    RData::A(A::new(
                        octets[0],
                        octets[1],
                        octets[2],
                        octets[3].wrapping_add(index),
                    )),
                ));
            }
        }
        if let Some(edns) = &request.edns {
            let mut reply = Edns::new();
            reply.set_max_payload(1232);
            if let Some(EdnsOption::Subnet(subnet)) =
                edns.option(hickory_proto::rr::rdata::opt::EdnsCode::Subnet)
            {
                reply
                    .options_mut()
                    .insert(EdnsOption::Subnet(ClientSubnet::new(
                        subnet.addr(),
                        subnet.source_prefix(),
                        subnet.source_prefix(),
                    )));
            }
            response.set_edns(reply);
        }
        Reaction::Reply(response.to_vec().unwrap())
    }
}

pub fn query(name: &str, record_type: RecordType) -> Message {
    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), record_type));
    message
}

pub fn with_edns(mut message: Message, payload: u16, subnet: Option<&str>) -> Message {
    let mut edns = Edns::new();
    edns.set_max_payload(payload);
    if let Some(subnet) = subnet {
        let net: ipnet::IpNet = subnet.parse().unwrap();
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::from(net)));
    }
    message.set_edns(edns);
    message
}

pub fn subnets(message: &Message) -> Vec<(IpAddr, u8, u8)> {
    message.edns.as_ref().map_or_else(Vec::new, |edns| {
        edns.options()
            .as_ref()
            .iter()
            .filter_map(|(_, option)| match option {
                EdnsOption::Subnet(subnet) => {
                    Some((subnet.addr(), subnet.source_prefix(), subnet.scope_prefix()))
                }
                _ => None,
            })
            .collect()
    })
}

pub fn answers(message: &Message) -> Vec<Ipv4Addr> {
    message
        .answers
        .iter()
        .filter_map(|record| match &record.data {
            RData::A(A(address)) => Some(*address),
            _ => None,
        })
        .collect()
}

pub async fn udp_exchange(server: SocketAddr, packet: &[u8], within: Duration) -> Option<Vec<u8>> {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(packet, server).await.unwrap();
    let mut buffer = vec![0_u8; 8192];
    let (length, _) = timeout(within, socket.recv_from(&mut buffer))
        .await
        .ok()?
        .ok()?;
    buffer.truncate(length);
    Some(buffer)
}

pub async fn udp_query(server: SocketAddr, message: &Message) -> Message {
    let reply = udp_exchange(server, &message.to_vec().unwrap(), Duration::from_secs(3))
        .await
        .expect("no udp reply");
    let reply = Message::from_vec(&reply).unwrap();
    assert_eq!(reply.metadata.id, message.metadata.id);
    assert_eq!(reply.metadata.message_type, MessageType::Response);
    reply
}

pub async fn tcp_send(stream: &mut TcpStream, message: &Message) {
    let packet = message.to_vec().unwrap();
    let mut frame = u16::try_from(packet.len()).unwrap().to_be_bytes().to_vec();
    frame.extend_from_slice(&packet);
    stream.write_all(&frame).await.unwrap();
}

pub async fn tcp_receive(stream: &mut TcpStream) -> Option<Message> {
    let length = timeout(Duration::from_secs(3), stream.read_u16())
        .await
        .ok()?
        .ok()?;
    let mut packet = vec![0_u8; usize::from(length)];
    timeout(Duration::from_secs(3), stream.read_exact(&mut packet))
        .await
        .ok()?
        .ok()?;
    Some(Message::from_vec(&packet).unwrap())
}

pub async fn tcp_query(server: SocketAddr, message: &Message) -> Message {
    let mut stream = TcpStream::connect(server).await.unwrap();
    tcp_send(&mut stream, message).await;
    let reply = tcp_receive(&mut stream).await.expect("no tcp reply");
    assert_eq!(reply.metadata.id, message.metadata.id);
    reply
}

pub struct Harness {
    pub addresses: Vec<SocketAddr>,
    _server: Guard,
}

pub struct Topology {
    pub doh: SocketAddr,
    pub primary: String,
    pub socks: SocketAddr,
    pub dot: SocketAddr,
    pub interval_ms: u32,
    pub fail_threshold: u32,
    pub success_threshold: u32,
    pub query_timeout_ms: u32,
    pub limits: &'static str,
}

impl Topology {
    pub fn new(doh: SocketAddr, socks: SocketAddr, dot: SocketAddr) -> Self {
        Self {
            doh,
            primary: PINNED_DOH.to_owned(),
            socks,
            dot,
            interval_ms: 40,
            fail_threshold: 3,
            success_threshold: 3,
            query_timeout_ms: 400,
            limits: "",
        }
    }

    pub fn config(&self) -> String {
        format!(
            r#"
            [primary]
            kind = "doh"
            address = "{primary}"
            server_name = "dns.google"
            path = "/dns-query"
            socks5 = "{socks}"

            [backup]
            kind = "dot"
            address = "{dot}"
            server_name = "dns.alidns.com"

            [health]
            qname = "probe.test."
            interval_ms = {interval_ms}
            timeout_ms = 400
            fail_threshold = {fail_threshold}
            success_threshold = {success_threshold}

            [limits]
            connect_timeout_ms = 400
            query_timeout_ms = {query_timeout_ms}
            tcp_idle_ms = 800
            {limits}

            [[listener]]
            name = "l22"
            bind = "127.0.0.1:0"
            ecs = "183.248.6.0/24"

            [[listener]]
            name = "l23"
            bind = "127.0.0.1:0"
            ecs = "123.156.124.0/24"
            "#,
            primary = self.primary,
            socks = self.socks,
            dot = self.dot,
            interval_ms = self.interval_ms,
            fail_threshold = self.fail_threshold,
            success_threshold = self.success_threshold,
            query_timeout_ms = self.query_timeout_ms,
            limits = self.limits,
        )
    }
}

pub async fn start(pki: &Pki, config: &str) -> Harness {
    let config: Config = config.parse().unwrap();
    let tls = tls::client_config([pki.ca()]).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let server = loop {
        match Server::bind(&config, &tls).await {
            Ok(server) => break server,
            Err(error) if std::time::Instant::now() > deadline => {
                panic!("cannot bind: {error:#}")
            }
            Err(_) => {}
        }
    };
    let addresses = server.addresses().unwrap();
    Harness {
        addresses,
        _server: Guard(tokio::spawn(async move { drop(server.run().await) })),
    }
}

pub const GOOGLE: Ipv4Addr = Ipv4Addr::new(10, 1, 1, 1);
pub const ALIDNS: Ipv4Addr = Ipv4Addr::new(10, 2, 2, 2);

pub struct Fixture {
    pub doh: servers::Doh,
    pub dot: servers::Dot,
    pub socks: servers::Socks,
    pub harness: Harness,
}

pub async fn fixture_with(
    trusted: &Pki,
    doh_cert: (&Pki, &str),
    dot_cert: (&Pki, &str),
    customize: impl FnOnce(&mut Topology),
) -> Fixture {
    let doh = servers::doh(doh_cert.0, doh_cert.1, GOOGLE).await;
    let dot = servers::dot(dot_cert.0, dot_cert.1, ALIDNS).await;
    let socks = servers::socks(doh.address).await;
    let mut topology = Topology::new(doh.address, socks.address, dot.address);
    customize(&mut topology);
    let harness = start(trusted, &topology.config()).await;
    Fixture {
        doh,
        dot,
        socks,
        harness,
    }
}

pub async fn fixture(customize: impl FnOnce(&mut Topology)) -> Fixture {
    let pki = Pki::new();
    fixture_with(
        &pki,
        (&pki, "dns.google"),
        (&pki, "dns.alidns.com"),
        customize,
    )
    .await
}

pub fn unused_address() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

pub async fn wait_for_startup_probes(doh: &servers::Doh) {
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while seen_for(&doh.brain, "probe.test.").len() < 2 {
        assert!(
            std::time::Instant::now() < deadline,
            "the startup probes never arrived"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

pub fn seen_for(brain: &Brain, name: &str) -> Vec<Message> {
    brain
        .seen()
        .into_iter()
        .filter(|message| message.queries[0].name().to_ascii() == name)
        .collect()
}
