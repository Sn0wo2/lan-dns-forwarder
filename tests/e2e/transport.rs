use std::{sync::atomic::Ordering, time::Duration};

use hickory_proto::{op::ResponseCode, rr::RecordType};
use tokio::time::sleep;

use crate::common::{
    Fixture, GOOGLE, Pki, answers, fixture, fixture_with, query, udp_query, unused_address,
};

async fn assert_doh_is_refused(f: &Fixture) {
    let listener = f.harness.addresses[0];
    for _ in 0..6 {
        let reply = udp_query(listener, &query("example.com.", RecordType::A)).await;
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert!(reply.answers.is_empty());
        sleep(Duration::from_millis(40)).await;
    }
    assert!(
        !f.socks.targets.lock().unwrap().is_empty(),
        "the TLS path through the proxy must actually have been attempted"
    );
    assert!(
        f.doh.requests.lock().unwrap().is_empty(),
        "no HTTP request may be sent over an unauthenticated session"
    );
    assert!(f.doh.brain.seen().is_empty());
    assert!(f.dot.brain.seen().is_empty());
}

#[tokio::test]
async fn doh_never_falls_back_to_a_direct_connection() {
    let f = fixture(|t| {
        t.primary = t.doh.to_string();
        t.socks = unused_address();
        t.fail_threshold = 100_000;
    })
    .await;
    for listener in &f.harness.addresses {
        for _ in 0..5 {
            let reply = udp_query(*listener, &query("example.com.", RecordType::A)).await;
            assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
            sleep(Duration::from_millis(30)).await;
        }
    }
    sleep(Duration::from_millis(300)).await;
    assert_eq!(
        f.doh.connections.load(Ordering::SeqCst),
        0,
        "the DoH server is directly reachable but must only ever be reached through the proxy"
    );
    assert!(f.doh.requests.lock().unwrap().is_empty());
    assert!(f.dot.brain.seen().is_empty());
}

#[tokio::test]
async fn every_doh_connection_is_relayed_by_the_proxy() {
    let f = fixture(|t| t.primary = t.doh.to_string()).await;
    let reply = udp_query(
        f.harness.addresses[0],
        &query("example.com.", RecordType::A),
    )
    .await;
    assert_eq!(answers(&reply), [GOOGLE]);

    let targets = f.socks.targets.lock().unwrap().clone();
    assert!(!targets.is_empty());
    assert!(
        targets
            .iter()
            .all(|target| *target == f.doh.address.to_string()),
        "{targets:?}"
    );
    let connections = f.doh.connections.load(Ordering::SeqCst);
    assert!(
        (1..=targets.len()).contains(&connections),
        "{connections} DoH connections for {} proxied connects",
        targets.len()
    );
}

#[tokio::test]
async fn doh_fails_closed_on_a_wrong_hostname() {
    let pki = Pki::new();
    let f = fixture_with(
        &pki,
        (&pki, "not-google.example"),
        (&pki, "dns.alidns.com"),
        |t| t.fail_threshold = 100_000,
    )
    .await;
    assert_doh_is_refused(&f).await;
}

#[tokio::test]
async fn doh_fails_closed_on_an_untrusted_ca() {
    let (trusted, stranger) = (Pki::new(), Pki::new());
    let f = fixture_with(
        &trusted,
        (&stranger, "dns.google"),
        (&trusted, "dns.alidns.com"),
        |t| t.fail_threshold = 100_000,
    )
    .await;
    assert_doh_is_refused(&f).await;
}
