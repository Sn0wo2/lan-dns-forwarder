use std::{collections::HashMap, sync::atomic::Ordering, time::Duration};

use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{Name, RecordType},
};
use tokio::net::TcpStream;

use crate::common::{
    GOOGLE, PINNED_DOH, answers, fixture, query, seen_for, subnets, tcp_query, tcp_receive,
    tcp_send, udp_exchange, udp_query, with_edns,
};

#[tokio::test]
async fn primary_is_doh_through_socks5_with_a_static_ecs_per_listener() {
    let f = fixture(|_| {}).await;

    let client_ecs = with_edns(
        query("example.com.", RecordType::A),
        1232,
        Some("9.9.9.0/24"),
    );
    for (listener, expected) in [(0, "183.248.6.0"), (1, "123.156.124.0")] {
        let reply = udp_query(f.harness.addresses[listener], &client_ecs).await;
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert_eq!(answers(&reply), [GOOGLE]);
        assert!(
            subnets(&reply).is_empty(),
            "ECS must not leak to the client"
        );
        assert_eq!(reply.queries, client_ecs.queries);

        let tcp = tcp_query(f.harness.addresses[listener], &client_ecs).await;
        assert_eq!(answers(&tcp), [GOOGLE]);
        assert!(subnets(&tcp).is_empty());

        let seen = seen_for(&f.doh.brain, "example.com.");
        let latest = seen.last().unwrap();
        assert_eq!(
            subnets(latest),
            [(expected.parse().unwrap(), 24, 0)],
            "listener {listener} must send only its own static ECS"
        );
        assert_eq!(latest.metadata.id, 0, "DoH requests use id 0");
    }
    assert_eq!(seen_for(&f.doh.brain, "example.com.").len(), 4);

    let requests = f.doh.requests.lock().unwrap().clone();
    assert!(!requests.is_empty());
    assert!(
        requests
            .iter()
            .all(|request| request == &("POST".into(), "dns.google".into(), "/dns-query".into())),
        "{requests:?}"
    );
    let targets = f.socks.targets.lock().unwrap().clone();
    assert!(!targets.is_empty());
    assert!(
        targets.iter().all(|target| target == PINNED_DOH),
        "{targets:?}"
    );
    assert!(
        f.dot.brain.seen().is_empty(),
        "the backup stays unused while the primary is healthy"
    );
    assert!(!f.socks.down.load(Ordering::SeqCst));
}

#[tokio::test]
async fn health_probes_use_the_listener_ecs_over_the_real_path() {
    let f = fixture(|_| {}).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let probes = seen_for(&f.doh.brain, "probe.test.");
    assert!(probes.len() >= 4, "{} probes", probes.len());
    let mut ecs: Vec<_> = probes.iter().flat_map(subnets).collect();
    ecs.sort_unstable();
    ecs.dedup();
    assert_eq!(
        ecs,
        [
            ("123.156.124.0".parse().unwrap(), 24, 0),
            ("183.248.6.0".parse().unwrap(), 24, 0)
        ]
    );
    assert!(f.dot.brain.seen().is_empty(), "the backup is never probed");
    assert!(
        f.socks
            .targets
            .lock()
            .unwrap()
            .iter()
            .all(|target| target == PINNED_DOH)
    );
}

#[tokio::test]
async fn clients_without_edns_get_no_opt_and_the_ecs_is_still_sent_upstream() {
    let f = fixture(|_| {}).await;
    let plain = query("plain.example.", RecordType::A);

    let reply = udp_query(f.harness.addresses[1], &plain).await;
    assert!(reply.edns.is_none());
    assert_eq!(answers(&reply), [GOOGLE]);
    assert!(reply.metadata.recursion_available);

    let seen = seen_for(&f.doh.brain, "plain.example.");
    assert_eq!(
        subnets(&seen[0]),
        [("123.156.124.0".parse().unwrap(), 24, 0)]
    );
}

#[tokio::test]
async fn udp_answers_are_truncated_but_tcp_answers_are_complete() {
    let f = fixture(|_| {}).await;
    let listener = f.harness.addresses[0];
    let within = Duration::from_secs(3);

    let plain = query("big.example.", RecordType::A);
    let raw = udp_exchange(listener, &plain.to_vec().unwrap(), within)
        .await
        .unwrap();
    let reply = Message::from_vec(&raw).unwrap();
    assert!(raw.len() <= 512, "{} bytes", raw.len());
    assert!(reply.metadata.truncation);
    assert!(reply.edns.is_none());
    assert!(!reply.answers.is_empty() && reply.answers.len() < 120);

    let large = with_edns(plain.clone(), 4096, None);
    let raw = udp_exchange(listener, &large.to_vec().unwrap(), within)
        .await
        .unwrap();
    let reply = Message::from_vec(&raw).unwrap();
    assert!(raw.len() <= 1232 && raw.len() > 512, "{} bytes", raw.len());
    assert!(reply.metadata.truncation);
    assert!(reply.edns.is_some());
    assert!(subnets(&reply).is_empty());

    let tcp = tcp_query(listener, &plain).await;
    assert!(!tcp.metadata.truncation);
    assert_eq!(answers(&tcp).len(), 120);
    assert!(tcp.edns.is_none());
}

#[tokio::test]
async fn pipelined_tcp_queries_are_all_answered_on_one_connection() {
    let f = fixture(|_| {}).await;
    let mut stream = TcpStream::connect(f.harness.addresses[1]).await.unwrap();

    let mut pending = HashMap::new();
    for index in 0..6_u16 {
        let name = format!("name{index}.example.");
        let mut message = query(&name, RecordType::A);
        message.metadata.id = 1000 + index;
        pending.insert(message.metadata.id, name);
        tcp_send(&mut stream, &message).await;
    }
    for _ in 0..6 {
        let reply = tcp_receive(&mut stream).await.expect("missing reply");
        let name = pending
            .remove(&reply.metadata.id)
            .expect("unknown or duplicate id");
        assert_eq!(reply.queries[0].name().to_ascii(), name);
        assert_eq!(answers(&reply), [GOOGLE]);
    }
    assert!(pending.is_empty());

    tcp_send(&mut stream, &query("later.example.", RecordType::A)).await;
    assert!(tcp_receive(&mut stream).await.is_some());
}

#[tokio::test]
async fn malformed_and_unsupported_queries_get_protocol_answers() {
    let f = fixture(|_| {}).await;
    let listener = f.harness.addresses[0];

    let mut update = query("example.com.", RecordType::A);
    update.metadata.id = 41;
    update.metadata.op_code = OpCode::Update;
    let mut two = query("example.com.", RecordType::A);
    two.metadata.id = 42;
    two.add_query(Query::query(
        Name::from_ascii("example.org.").unwrap(),
        RecordType::AAAA,
    ));
    for (message, code) in [(update, ResponseCode::NotImp), (two, ResponseCode::FormErr)] {
        let udp = udp_query(listener, &message).await;
        assert_eq!(udp.metadata.response_code, code);
        assert!(udp.answers.is_empty());
        let tcp = tcp_query(listener, &message).await;
        assert_eq!(tcp.metadata.response_code, code);
    }

    let mut truncated = query("example.com.", RecordType::A);
    truncated.metadata.id = 43;
    let mut packet = truncated.to_vec().unwrap();
    packet.truncate(20);
    let raw = udp_exchange(listener, &packet, Duration::from_secs(3))
        .await
        .expect("a readable header deserves a FORMERR");
    let reply = Message::from_vec(&raw).unwrap();
    assert_eq!(reply.metadata.id, 43);
    assert_eq!(reply.metadata.response_code, ResponseCode::FormErr);

    let mut response = query("example.com.", RecordType::A);
    response.metadata.message_type = MessageType::Response;
    let quiet = Duration::from_millis(300);
    for packet in [response.to_vec().unwrap(), vec![1, 2, 3]] {
        assert!(udp_exchange(listener, &packet, quiet).await.is_none());
    }

    let alive = udp_query(listener, &query("example.com.", RecordType::A)).await;
    assert_eq!(answers(&alive), [GOOGLE]);
}
