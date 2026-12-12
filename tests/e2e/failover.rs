use std::{
    net::{IpAddr, SocketAddr},
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

use hickory_proto::{
    op::{Message, ResponseCode},
    rr::RecordType,
};
use tokio::{task::JoinSet, time::sleep};

use crate::common::{
    ALIDNS, Fixture, GOOGLE, Mode, PINNED_DOH, Pki, answers, fixture, fixture_with, query, subnets,
    tcp_query, udp_query, wait_for_startup_probes,
};

async fn eventually(
    server: SocketAddr,
    within: Duration,
    accept: impl Fn(&Message) -> bool,
) -> Instant {
    let deadline = Instant::now() + within;
    loop {
        let reply = udp_query(server, &query("example.com.", RecordType::A)).await;
        if accept(&reply) {
            return Instant::now();
        }
        assert!(
            Instant::now() < deadline,
            "condition not reached in {within:?}"
        );
        sleep(Duration::from_millis(25)).await;
    }
}

async fn assert_backup_is_refused(f: &Fixture) {
    f.doh.brain.set_mode(Mode::Down);
    let listener = f.harness.addresses[0];
    let question = query("example.com.", RecordType::A);
    let deadline = Instant::now() + Duration::from_secs(5);
    while f.dot.connections.load(Ordering::SeqCst) == 0 {
        let reply = udp_query(listener, &question).await;
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert!(Instant::now() < deadline, "the backup was never selected");
        sleep(Duration::from_millis(25)).await;
    }
    for _ in 0..8 {
        let reply = udp_query(listener, &question).await;
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert!(reply.answers.is_empty());
        sleep(Duration::from_millis(30)).await;
    }
    assert!(
        f.dot.brain.seen().is_empty(),
        "no DNS may be sent over an unauthenticated session"
    );
}

#[tokio::test]
async fn business_failures_get_servfail_and_never_retry_on_the_backup() {
    let f = fixture(|t| {
        t.interval_ms = 60_000;
        t.fail_threshold = 1;
    })
    .await;
    wait_for_startup_probes(&f.doh).await;
    for mode in [Mode::Garbage, Mode::WrongQuestion, Mode::Silent, Mode::Down] {
        f.doh.brain.set_mode(mode);
        for listener in &f.harness.addresses {
            let question = query("example.com.", RecordType::A);
            let udp = udp_query(*listener, &question).await;
            assert_eq!(
                udp.metadata.response_code,
                ResponseCode::ServFail,
                "{mode:?}"
            );
            assert!(udp.answers.is_empty(), "{mode:?}");
            assert_eq!(udp.queries, question.queries);
            let tcp = tcp_query(*listener, &question).await;
            assert_eq!(
                tcp.metadata.response_code,
                ResponseCode::ServFail,
                "{mode:?}"
            );
        }
    }
    assert!(
        f.dot.brain.seen().is_empty(),
        "no business query may be retried on the backup"
    );
    assert_eq!(f.dot.connections.load(Ordering::SeqCst), 0);

    f.doh.brain.set_mode(Mode::Normal);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let reply = udp_query(
            f.harness.addresses[0],
            &query("example.com.", RecordType::A),
        )
        .await;
        assert_ne!(
            answers(&reply),
            [ALIDNS],
            "business failures must never switch the listener to the backup"
        );
        if answers(&reply) == [GOOGLE] {
            break;
        }
        assert!(Instant::now() < deadline, "the primary never recovered");
        sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn backup_is_used_only_after_the_probe_threshold_and_primary_returns_with_hysteresis() {
    let interval = Duration::from_millis(300);
    let f = fixture(|t| {
        t.interval_ms = 300;
        t.fail_threshold = 3;
        t.success_threshold = 3;
    })
    .await;
    let listener = f.harness.addresses[0];
    let question = query("example.com.", RecordType::A);
    assert_eq!(answers(&udp_query(listener, &question).await), [GOOGLE]);

    let down_at = Instant::now();
    f.doh.brain.set_mode(Mode::Down);
    let first = udp_query(listener, &question).await;
    assert_eq!(first.metadata.response_code, ResponseCode::ServFail);
    assert!(
        f.dot.brain.seen().is_empty(),
        "no backup use before the threshold"
    );

    let switched = eventually(listener, Duration::from_secs(6), |reply| {
        answers(reply) == [ALIDNS]
    })
    .await;
    assert!(
        switched - down_at >= interval + interval / 2,
        "three failed probes need two intervals, took {:?}",
        switched - down_at
    );
    assert!(!f.dot.brain.seen().is_empty());
    assert!(
        f.socks
            .targets
            .lock()
            .unwrap()
            .iter()
            .all(|target| target == PINNED_DOH),
        "the domestic DoT backup must be reached directly, never through the proxy"
    );

    let up_at = Instant::now();
    f.doh.brain.set_mode(Mode::Normal);
    let still_backup = udp_query(listener, &question).await;
    assert_eq!(
        answers(&still_backup),
        [ALIDNS],
        "one healthy moment must not switch back"
    );

    let recovered = eventually(listener, Duration::from_secs(6), |reply| {
        answers(reply) == [GOOGLE]
    })
    .await;
    assert!(
        recovered - up_at >= interval + interval / 2,
        "three good probes need two intervals, took {:?}",
        recovered - up_at
    );
}

#[tokio::test]
async fn listeners_keep_independent_health_state() {
    let f = fixture(|t| {
        t.interval_ms = 40;
        t.fail_threshold = 2;
    })
    .await;
    let (l22, l23) = (f.harness.addresses[0], f.harness.addresses[1]);
    let question = query("example.com.", RecordType::A);
    assert_eq!(answers(&udp_query(l22, &question).await), [GOOGLE]);
    assert_eq!(answers(&udp_query(l23, &question).await), [GOOGLE]);

    f.doh.brain.block_ecs(Some("183.248.6.0".parse().unwrap()));
    eventually(l22, Duration::from_secs(5), |reply| {
        answers(reply) == [ALIDNS]
    })
    .await;
    for _ in 0..10 {
        assert_eq!(
            answers(&udp_query(l23, &question).await),
            [GOOGLE],
            "l23 must keep using the primary while only l22's path is failing"
        );
        sleep(Duration::from_millis(30)).await;
    }
    let backup_ecs: Vec<_> = f.dot.brain.seen().iter().flat_map(subnets).collect();
    assert!(!backup_ecs.is_empty());
    assert!(
        backup_ecs
            .iter()
            .all(|ecs| *ecs == ("183.248.6.0".parse::<IpAddr>().unwrap(), 24, 0)),
        "only l22 may reach the backup, with its own ECS: {backup_ecs:?}"
    );

    f.doh.brain.block_ecs(None);
    eventually(l22, Duration::from_secs(5), |reply| {
        answers(reply) == [GOOGLE]
    })
    .await;
}

#[tokio::test]
async fn dot_backup_fails_closed_on_a_wrong_hostname() {
    let pki = Pki::new();
    let f = fixture_with(
        &pki,
        (&pki, "dns.google"),
        (&pki, "not-alidns.example"),
        |t| t.fail_threshold = 1,
    )
    .await;
    assert_backup_is_refused(&f).await;
}

#[tokio::test]
async fn dot_backup_fails_closed_on_an_untrusted_ca() {
    let (trusted, stranger) = (Pki::new(), Pki::new());
    let f = fixture_with(
        &trusted,
        (&trusted, "dns.google"),
        (&stranger, "dns.alidns.com"),
        |t| t.fail_threshold = 1,
    )
    .await;
    assert_backup_is_refused(&f).await;
}

#[tokio::test]
async fn concurrent_queries_share_one_connect_failure() {
    let f = fixture(|t| t.fail_threshold = 100_000).await;
    f.socks.down.store(true, Ordering::SeqCst);
    f.doh.brain.set_mode(Mode::Down);
    let listener = f.harness.addresses[0];
    let question = query("example.com.", RecordType::A);
    assert_eq!(
        udp_query(listener, &question).await.metadata.response_code,
        ResponseCode::ServFail
    );

    let before = f.socks.targets.lock().unwrap().len();
    let mut burst = JoinSet::new();
    for _ in 0..40 {
        let question = question.clone();
        burst.spawn(async move { udp_query(listener, &question).await });
    }
    while let Some(reply) = burst.join_next().await {
        assert_eq!(
            reply.unwrap().metadata.response_code,
            ResponseCode::ServFail
        );
    }
    let attempts = f.socks.targets.lock().unwrap().len() - before;
    assert!(attempts <= 2, "{attempts} connect attempts for 40 queries");
}

#[tokio::test]
async fn a_silent_backup_connection_is_replaced_after_one_timeout() {
    let f = fixture(|t| t.fail_threshold = 1).await;
    let listener = f.harness.addresses[0];
    let question = query("example.com.", RecordType::A);
    f.doh.brain.set_mode(Mode::Down);
    eventually(listener, Duration::from_secs(5), |reply| {
        answers(reply) == [ALIDNS]
    })
    .await;
    let opened = f.dot.connections.load(Ordering::SeqCst);

    f.dot.brain.stall_open_connections();
    let stalled = udp_query(listener, &question).await;
    assert_eq!(
        stalled.metadata.response_code,
        ResponseCode::ServFail,
        "a query on a dead connection fails and is not retried"
    );
    assert_eq!(answers(&udp_query(listener, &question).await), [ALIDNS]);
    assert_eq!(
        f.dot.connections.load(Ordering::SeqCst),
        opened + 1,
        "the silent connection must have been replaced by exactly one new one"
    );
}

#[tokio::test]
async fn a_silent_primary_connection_is_replaced_without_using_the_backup() {
    let f = fixture(|t| t.fail_threshold = 100_000).await;
    let listener = f.harness.addresses[0];
    assert_eq!(
        answers(&udp_query(listener, &query("example.com.", RecordType::A)).await),
        [GOOGLE]
    );
    let opened = f.doh.connections.load(Ordering::SeqCst);

    f.doh.brain.stall_open_connections();
    eventually(listener, Duration::from_secs(5), |reply| {
        answers(reply) == [GOOGLE]
    })
    .await;
    assert!(f.doh.connections.load(Ordering::SeqCst) > opened);
    assert!(f.dot.brain.seen().is_empty());
}

#[tokio::test]
async fn an_unanswered_name_does_not_recycle_a_connection_that_is_still_answering() {
    let f = fixture(|_| {}).await;
    let listener = f.harness.addresses[0];
    wait_for_startup_probes(&f.doh).await;
    let opened = f.doh.connections.load(Ordering::SeqCst);

    let stalled = udp_query(listener, &query("stall.example.", RecordType::A)).await;
    assert_eq!(stalled.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(
        answers(&udp_query(listener, &query("example.com.", RecordType::A)).await),
        [GOOGLE]
    );
    assert_eq!(
        f.doh.connections.load(Ordering::SeqCst),
        opened,
        "a connection that keeps answering other queries must not be torn down"
    );
}
