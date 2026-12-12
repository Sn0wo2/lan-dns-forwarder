use std::time::{Duration, Instant};

use hickory_proto::{
    op::{Message, ResponseCode},
    rr::RecordType,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinSet,
    time::{sleep, timeout},
};

use crate::common::{
    GOOGLE, Mode, answers, fixture, query, tcp_receive, tcp_send, udp_exchange, udp_query,
    wait_for_startup_probes,
};

async fn closed_by_peer(stream: &mut TcpStream, within: Duration) -> bool {
    let mut byte = [0_u8; 1];
    matches!(
        timeout(within, stream.read(&mut byte)).await,
        Ok(Ok(0) | Err(_))
    )
}

async fn try_tcp_query(server: std::net::SocketAddr) -> Option<Message> {
    let mut stream = TcpStream::connect(server).await.ok()?;
    let packet = query("example.com.", RecordType::A).to_vec().ok()?;
    let mut frame = u16::try_from(packet.len()).ok()?.to_be_bytes().to_vec();
    frame.extend_from_slice(&packet);
    stream.write_all(&frame).await.ok()?;
    tcp_receive(&mut stream).await
}

#[tokio::test]
async fn tcp_connections_are_capped_and_their_slots_are_released() {
    let f = fixture(|t| t.limits = "tcp_connections = 2").await;
    let listener = f.harness.addresses[0];
    let first = TcpStream::connect(listener).await.unwrap();
    let mut second = TcpStream::connect(listener).await.unwrap();
    let mut third = TcpStream::connect(listener).await.unwrap();
    assert!(
        closed_by_peer(&mut third, Duration::from_secs(2)).await,
        "a connection over the cap must be closed"
    );

    tcp_send(&mut second, &query("example.com.", RecordType::A)).await;
    assert!(tcp_receive(&mut second).await.is_some());

    drop(first);
    let deadline = Instant::now() + Duration::from_millis(400);
    let reply = loop {
        if let Some(reply) = try_tcp_query(listener).await {
            break reply;
        }
        assert!(
            Instant::now() < deadline,
            "the slot of a closed connection was not released"
        );
        sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(answers(&reply), [GOOGLE]);
}

#[tokio::test]
async fn idle_tcp_connections_are_closed() {
    let f = fixture(|_| {}).await;
    let mut stream = TcpStream::connect(f.harness.addresses[0]).await.unwrap();
    let started = Instant::now();
    assert!(closed_by_peer(&mut stream, Duration::from_secs(3)).await);
    assert!(started.elapsed() >= Duration::from_millis(700));
}

#[tokio::test]
async fn oversized_queries_are_dropped_over_udp_and_close_the_tcp_connection() {
    let f = fixture(|_| {}).await;
    let listener = f.harness.addresses[0];

    let mut huge = query("example.com.", RecordType::A).to_vec().unwrap();
    huge.resize(5000, 0);
    assert!(
        udp_exchange(listener, &huge, Duration::from_millis(300))
            .await
            .is_none()
    );

    let mut stream = TcpStream::connect(listener).await.unwrap();
    stream.write_all(&5000_u16.to_be_bytes()).await.unwrap();
    stream.write_all(&huge).await.ok();
    assert!(closed_by_peer(&mut stream, Duration::from_secs(2)).await);

    let alive = udp_query(listener, &query("example.com.", RecordType::A)).await;
    assert_eq!(answers(&alive), [GOOGLE]);
}

#[tokio::test]
async fn udp_queries_beyond_the_inflight_cap_are_dropped_and_the_service_recovers() {
    let f = fixture(|t| {
        t.limits = "udp_inflight = 2";
        t.fail_threshold = 100_000;
        t.interval_ms = 60_000;
        t.query_timeout_ms = 1500;
    })
    .await;
    let listener = f.harness.addresses[0];

    wait_for_startup_probes(&f.doh).await;
    f.doh.brain.set_mode(Mode::Silent);
    let baseline = f.doh.requests.lock().unwrap().len();

    let mut burst = JoinSet::new();
    for index in 0..6_u16 {
        let mut message = query("stalled.example.", RecordType::A);
        message.metadata.id = 500 + index;
        let packet = message.to_vec().unwrap();
        burst.spawn(
            async move { udp_exchange(listener, &packet, Duration::from_millis(2500)).await },
        );
    }
    let mut replies = Vec::new();
    while let Some(outcome) = burst.join_next().await {
        if let Some(raw) = outcome.unwrap() {
            replies.push(Message::from_vec(&raw).unwrap());
        }
    }
    assert_eq!(
        replies.len(),
        2,
        "only the capped number of queries is served"
    );
    assert!(
        replies
            .iter()
            .all(|reply| reply.metadata.response_code == ResponseCode::ServFail)
    );
    assert_eq!(
        f.doh.requests.lock().unwrap().len() - baseline,
        2,
        "the cap must also bound the load placed on the upstream"
    );

    f.doh.brain.set_mode(Mode::Normal);
    let reply = udp_query(listener, &query("example.com.", RecordType::A)).await;
    assert_eq!(answers(&reply), [GOOGLE]);
}

#[tokio::test]
async fn tcp_pipeline_depth_bounds_concurrent_upstream_queries_per_connection() {
    let f = fixture(|t| {
        t.limits = "tcp_pipeline = 2";
        t.interval_ms = 60_000;
        t.fail_threshold = 1;
    })
    .await;
    wait_for_startup_probes(&f.doh).await;
    f.doh.brain.set_mode(Mode::Silent);
    let baseline = f.doh.requests.lock().unwrap().len();

    let mut stream = TcpStream::connect(f.harness.addresses[0]).await.unwrap();
    let started = Instant::now();
    for index in 0..6_u16 {
        let mut message = query("stalled.example.", RecordType::A);
        message.metadata.id = 700 + index;
        tcp_send(&mut stream, &message).await;
    }
    for _ in 0..6 {
        let reply = tcp_receive(&mut stream).await.expect("missing reply");
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    }
    assert!(
        started.elapsed() >= Duration::from_millis(1100),
        "six stalled queries at depth two need three 400 ms rounds, took {:?}",
        started.elapsed()
    );
    assert_eq!(f.doh.requests.lock().unwrap().len() - baseline, 6);
}
