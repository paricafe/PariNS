use super::*;
use crate::ingress::Ingress;
use futures_util::FutureExt;
use hickory_proto::{
    op::{Message, Query, ResponseCode},
    rr::{Name, RData, Record, RecordType, rdata::A},
};
use std::time::Instant;

fn ingress() -> (watch::Sender<bool>, Ingress) {
    let mut config = Config::parse(include_str!("../../parins.example.toml")).unwrap();
    config.upstreams.servers = vec!["127.0.0.1:9".to_owned()];
    let (stop, receiver) = watch::channel(false);
    let ingress = Ingress {
        resolver: Arc::new(Resolver::from_config(&config)),
        queries: Arc::new(Semaphore::new(1)),
        connections: Arc::new(Semaphore::new(1)),
        source_limits: Arc::new(crate::limits::Limiter::new(&config.source_limits)),
        stop: receiver,
        io_timeout: Duration::from_secs(1),
        shutdown_grace: Duration::from_secs(1),
        max_streams: 1,
    };
    (stop, ingress)
}

fn query() -> Message {
    let mut query = Message::query();
    query.add_query(Query::query(
        Name::from_ascii("delivery.test.").unwrap(),
        RecordType::A,
    ));
    query
}

#[tokio::test]
async fn reaping_a_batch_collects_all_finished_tasks_without_waiting_for_live_ones() {
    let (_stop, ingress) = ingress();
    let mut tasks = JoinSet::new();
    let live = tasks.spawn(std::future::pending::<()>());
    let finished: Vec<_> = (0..32).map(|_| tasks.spawn(async {})).collect();
    timeout(Duration::from_secs(2), async {
        while finished.iter().any(|task| !task.is_finished()) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    reap_plain_tasks(&ingress, &mut tasks);
    assert_eq!(tasks.len(), 1);
    assert!(!live.is_finished());
    tasks.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_keeps_its_admission_when_a_competing_waiter_queues_during_dispatch() {
    let (stop, ingress) = ingress();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = tcp.local_addr().unwrap();
    let udp = Arc::new(udp::Socket::bind(address).await.unwrap());
    let listener = tokio::spawn(serve_plain(tcp, udp, ingress.clone()));
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.writable().await.unwrap();
    let bytes = query().to_vec().unwrap();
    let mut waiter = Box::pin(ingress.queries.acquire());
    let policy = toml::from_str("enabled=true\nblock_exact=['delivery.test']").unwrap();
    ingress
        .resolver
        .replace_policy_with(policy, || {
            client.try_send_to(&bytes, address)?;
            let deadline = Instant::now() + Duration::from_secs(2);
            while ingress.queries.available_permits() != 0 {
                assert!(Instant::now() < deadline);
                std::thread::yield_now();
            }
            // The policy lock holds the admitted query before its slow-path handoff.
            assert!(waiter.as_mut().now_or_never().is_none());
            Ok(())
        })
        .unwrap();
    let _permit = timeout(Duration::from_secs(2), waiter)
        .await
        .unwrap()
        .unwrap();
    let counters = ingress.resolver.metrics().snapshot().counters;
    assert_eq!(counters["udp_dropped"], 0);
    assert_eq!(counters["completed"], 1);
    assert_eq!(counters["query_blocked"], 1);
    stop.send(true).unwrap();
    listener.await.unwrap().unwrap();
}

#[tokio::test]
async fn cancelling_a_queued_fast_reply_before_first_poll_records_one_cancellation() {
    let (_stop, ingress) = ingress();
    let resolver = &ingress.resolver;
    let query = query();
    let mut answer = protocol::error_response(&query, ResponseCode::NoError);
    answer.add_answer(Record::from_rdata(
        query.queries[0].name().clone(),
        60,
        RData::A(A::new(192, 0, 2, 1)),
    ));
    let cache = resolver.cache();
    assert!(cache.insert_if_epoch(
        &query,
        &answer,
        crate::ecs::Scope::NoEcs,
        Instant::now(),
        cache.epoch(),
    ));
    let peer = "127.0.0.1".parse().unwrap();
    let permits = ingress.admit_query_permits_owned(peer).unwrap();
    let SyncWireOutcome::Reply(delivery) = resolver.try_resolve_wire_sync(
        &query.to_vec().unwrap(),
        peer,
        false,
        true,
        &mut Vec::new(),
    ) else {
        panic!("expected a quick cache hit");
    };
    let delivery = delivery.into_owned();
    let task = tokio::spawn(async move {
        let _permits = permits;
        delivery.delivered();
    });
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let counters = resolver.metrics().snapshot().counters;
    assert_eq!(counters["requests"], 1);
    assert_eq!(counters["completed"], 0);
    assert_eq!(counters["cancelled"], 1);
    assert_eq!(ingress.queries.available_permits(), 1);
}
