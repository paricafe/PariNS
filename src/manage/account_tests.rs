use super::*;
use crate::manage::{Active, ApiRequest, Manager, Store, api, auth_budget};
use axum::http::{HeaderValue, header};
use std::{sync::Mutex, task::Poll};
use tokio::{sync::Semaphore, task::JoinSet};

const PASSWORD: &str = "local-original-password";
const REPLACEMENT: &str = "local-replacement-password";

async fn fixture() -> (tempfile::TempDir, Arc<Shared>, HeaderMap) {
    let temp = tempfile::tempdir().unwrap();
    let address = "127.0.0.1:3000".parse().unwrap();
    let store = Store::open(&temp.path().join("state")).unwrap();
    store.save(&Stored {
        username: "admin".into(),
        password_hash: store::hash_password(PASSWORD).unwrap(),
        toml: "listen='127.0.0.1:0'\nquery_timeout_ms=200\ntcp_io_timeout_ms=500\nshutdown_grace_ms=100\nmax_inflight=16\nmax_tcp_connections=8\n[upstreams]\nservers=['127.0.0.1:9']\n".into(),
        previous: Some("listen='127.0.0.1:0'\nquery_timeout_ms=200\ntcp_io_timeout_ms=500\nshutdown_grace_ms=101\nmax_inflight=16\nmax_tcp_connections=8\n[upstreams]\nservers=['127.0.0.1:9']\n".into()),
        revision: 2,
    }).unwrap();
    let active = Arc::new(Mutex::new(Active {
        snapshot: Arc::new(Snapshot::initial()),
        sessions: Vec::new(),
    }));
    let manager = Arc::new(tokio::sync::Mutex::new(
        Manager::open(store, address, active.clone()).await.unwrap(),
    ));
    let shared = Arc::new(Shared {
        filter_tasks: tokio::sync::Mutex::new(JoinSet::new()),
        live: Default::default(),
        observation: {
            let owner = manager.lock().await;
            owner.observation.clone()
        },
        manager,
        active,
        auth: auth_budget::Budget::new(),
        mutation: Arc::new(Semaphore::new(1)),
        address,
    });
    let transport = shared.active.lock().unwrap().snapshot.clone();
    let session = shared.session(&transport).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:3000"));
    headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&format!("parins_session_http={}", session.token)).unwrap(),
    );
    headers.insert(
        "x-parins-session",
        HeaderValue::from_str(&session.binding).unwrap(),
    );
    (temp, shared, headers)
}

#[test]
fn reads_respond_while_owned_configuration_preparation_is_suspended() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(reads_during_blocked_preparation());
}

async fn reads_during_blocked_preparation() {
    let (_temp, shared, headers) = fixture().await;
    let before = request(&shared, &headers, "GET", "/api/status", json!(null))
        .await
        .unwrap();
    let manager = shared.manager.lock().await;
    let mut next = manager.saved.clone().unwrap();
    next.revision += 1;
    next.toml = next
        .toml
        .replace("query_timeout_ms=200", "query_timeout_ms=201");
    let preparation = manager.preparation(next).unwrap();
    drop(manager);
    let (release, wait) = std::sync::mpsc::channel();
    let (started, waiting) = tokio::sync::oneshot::channel();
    let blocker = tokio::task::spawn_blocking(move || {
        let _ = started.send(());
        let _ = wait.recv();
    });
    waiting.await.unwrap();
    let mut applying = Box::pin(preparation.run());
    assert!(futures_util::poll!(&mut applying).is_pending());
    let reads = tokio::time::timeout(std::time::Duration::from_millis(500), async {
        let status = request(&shared, &headers, "GET", "/api/status", json!(null))
            .await
            .unwrap();
        request(&shared, &headers, "GET", "/api/stats", json!(null))
            .await
            .unwrap();
        request(&shared, &headers, "POST", "/api/query-log/list", json!({}))
            .await
            .unwrap();
        request(&shared, &headers, "GET", "/api/session", json!(null))
            .await
            .unwrap();
        let config = request(&shared, &headers, "GET", "/api/config", json!(null))
            .await
            .unwrap();
        assert_eq!(config["revision"], before["revision"]);
        status
    })
    .await
    .expect("observations must not wait for configuration preparation");
    assert_eq!(reads["revision"], before["revision"]);
    assert_eq!(reads["generation"], before["generation"]);
    assert_eq!(reads["dns_health"]["ready"], true);
    shared
        .observation
        .services
        .metrics
        .inc(crate::metrics::Counter::CacheHits);
    let live = request(&shared, &headers, "GET", "/api/status", json!(null))
        .await
        .unwrap();
    assert_eq!(live["metrics"]["counters"]["cache_hits"], 1);
    release.send(()).unwrap();
    blocker.await.unwrap();
    let prepared = applying.await.unwrap();
    assert!(shared.manager.lock().await.commit(prepared).await.unwrap());
    let after = request(&shared, &headers, "GET", "/api/status", json!(null))
        .await
        .unwrap();
    assert_eq!(after["revision"], 3);
    assert!(after["generation"].as_u64() > before["generation"].as_u64());
    let manager = shared.manager.lock().await;
    let resolver = Arc::downgrade(manager.resolver().unwrap());
    manager.simulate_exit();
    tokio::task::yield_now().await;
    let failed = request(&shared, &headers, "GET", "/api/status", json!(null))
        .await
        .unwrap();
    assert_eq!(failed["running"], false);
    assert_eq!(failed["dns_health"]["state"], "failed");
    assert!(failed["cache"].is_null());
    drop(manager);
    shared.manager.lock().await.terminal_shutdown(true).await;
    assert!(
        resolver.upgrade().is_none(),
        "observation must not retain a stopped Resolver"
    );
}

#[tokio::test]
async fn status_marks_an_in_progress_stop_without_reporting_an_exit_or_readiness() {
    let (_temp, shared, headers) = fixture().await;
    let mut manager = shared.manager.lock().await;
    let mut stopping = Box::pin(manager.stop());
    assert!(futures_util::poll!(&mut stopping).is_pending());
    let status = request(&shared, &headers, "GET", "/api/status", json!(null))
        .await
        .unwrap();
    assert_eq!(status["dns_health"]["ready"], false);
    assert_eq!(status["lifecycle_phase"], "stopping");
    assert!(status["last_error"].is_null());
    stopping.await;
    let stopped = shared.observation.status();
    assert_eq!(stopped["lifecycle_phase"], "stable");
    assert_eq!(stopped["running"], false);
    assert_eq!(stopped["dns_health"]["ready"], false);
    manager.retry_startup().await;
    let started = shared.observation.status();
    assert_eq!(started["lifecycle_phase"], "stable");
    assert_eq!(started["dns_health"]["ready"], true);
    manager.terminal_shutdown(true).await;
}

#[tokio::test]
async fn status_does_not_report_an_exit_when_health_has_advanced_past_its_metadata() {
    let (_temp, shared, _headers) = fixture().await;
    let generation = shared.observation.status()["generation"].as_u64().unwrap();
    shared.observation.services.set_dns_health(
        crate::runtime_health::State::Running,
        generation + 1,
        None,
    );
    let status = shared.observation.status();
    assert_eq!(status["lifecycle_phase"], "starting");
    assert_eq!(status["dns_health"]["ready"], false);
    assert!(status["last_error"].is_null());
    shared.manager.lock().await.terminal_shutdown(true).await;
}

async fn request(
    shared: &Arc<Shared>,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: Value,
) -> Result<Value, ApiError> {
    let transport = shared.active.lock().unwrap().snapshot.clone();
    let mut cookie = None;
    let bytes = serde_json::to_vec(&body).unwrap();
    api(
        shared.clone(),
        transport,
        ApiRequest {
            peer: shared.address,
            method,
            path,
            headers,
            body: &bytes,
        },
        &mut cookie,
    )
    .await
}

fn rotation() -> Value {
    json!({"current_password":PASSWORD,"username":"replacement-admin","new_password":REPLACEMENT})
}

#[tokio::test]
async fn configuration_impact_matches_validation_and_runtime_ownership() {
    use super::super::runtime::ChangeImpact;
    let (_temp, shared, headers) = fixture().await;
    let base = shared
        .manager
        .lock()
        .await
        .saved
        .as_ref()
        .unwrap()
        .toml
        .clone();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = listener.local_addr().unwrap();
    drop(listener);
    let cases = [
        (
            format!("{base}\n[updates]\nauto_check=false\n"),
            ChangeImpact::UpdatesOnly,
        ),
        (
            format!("{base}\n[storage]\nflush_interval_ms=500\n"),
            ChangeImpact::Hot {
                replace_cache: false,
            },
        ),
        (
            format!("{base}\n[statistics]\nretention_secs=3600\n"),
            ChangeImpact::Hot {
                replace_cache: false,
            },
        ),
        (
            format!("{base}\n[filter]\nenabled=true\nblock_exact=['blocked.test']\n"),
            ChangeImpact::Hot {
                replace_cache: false,
            },
        ),
        (
            format!("{base}\n[cache]\nmax_entries=64\n"),
            ChangeImpact::Hot {
                replace_cache: true,
            },
        ),
        (
            format!("{base}\n[storage]\nflush_interval_ms=500\n[cache]\nmax_entries=65\n"),
            ChangeImpact::Hot {
                replace_cache: true,
            },
        ),
        (
            base.replace("127.0.0.1:0", &listen.to_string()),
            ChangeImpact::Restart,
        ),
    ];
    for (toml, impact) in cases {
        let (revision, generation, resolver, cache) = {
            let manager = shared.manager.lock().await;
            assert_eq!(manager.change_impact(&toml).unwrap(), impact);
            let resolver = manager.resolver().unwrap().clone();
            (
                manager.saved.as_ref().unwrap().revision,
                manager.status()["generation"].clone(),
                resolver.clone(),
                resolver.cache(),
            )
        };
        let validated = request(
            &shared,
            &headers,
            "POST",
            "/api/config/validate",
            json!({"toml":toml}),
        )
        .await
        .unwrap();
        assert_eq!(validated["restart_required"], impact.restart_required());
        let applied = request(
            &shared,
            &headers,
            "PUT",
            "/api/config",
            json!({"toml":toml,"revision":revision}),
        )
        .await
        .unwrap();
        assert_eq!(applied["restart_required"], impact.restart_required());
        let manager = shared.manager.lock().await;
        let current = manager.resolver().unwrap();
        assert_eq!(!Arc::ptr_eq(&resolver, current), impact.restart_required());
        let replaced = matches!(
            impact,
            ChangeImpact::Hot {
                replace_cache: true
            } | ChangeImpact::Restart
        );
        assert_eq!(!Arc::ptr_eq(&cache, &current.cache()), replaced);
        assert_eq!(
            manager.status()["generation"] != generation,
            impact.restart_required()
        );
    }
    shared.manager.lock().await.terminal_shutdown(true).await;
}

#[tokio::test]
async fn prepared_configuration_rechecks_revision_and_recovers_an_exited_hot_target() {
    let (_temp, shared, _headers) = fixture().await;
    let manager = shared.manager.lock().await;
    let mut stale = manager.saved.clone().unwrap();
    stale.revision += 1;
    stale.toml.push_str("\n[updates]\nauto_check=false\n");
    let preparation = manager.preparation(stale).unwrap();
    drop(manager);
    let stale = preparation.run().await.unwrap();
    let mut manager = shared.manager.lock().await;
    let mut next = manager.saved.clone().unwrap();
    next.revision += 1;
    next.toml
        .push_str("\n[updates]\ncheck_interval_hours=168\n");
    manager.apply(next).await.unwrap();
    let before = manager.saved.as_ref().unwrap().toml.clone();
    let rejected = invalid(manager.commit(stale).await.unwrap_err());
    assert_eq!(rejected.0, StatusCode::CONFLICT);
    assert_eq!(rejected.1, "REVISION");
    assert_eq!(manager.saved.as_ref().unwrap().toml, before);
    let mut hot = manager.saved.clone().unwrap();
    hot.revision += 1;
    hot.toml.push_str("\n[storage]\nflush_interval_ms=500\n");
    let preparation = manager.preparation(hot).unwrap();
    let generation = manager.status()["generation"].as_u64().unwrap();
    drop(manager);
    let prepared = preparation.run().await.unwrap();
    let mut manager = shared.manager.lock().await;
    manager.simulate_exit();
    tokio::task::yield_now().await;
    assert!(
        manager.commit(prepared).await.unwrap(),
        "an exited hot target requires a restart"
    );
    assert!(manager.status()["generation"].as_u64().unwrap() > generation);
    assert_eq!(shared.observation.status()["lifecycle_phase"], "stable");
    manager.terminal_shutdown(true).await;
}

#[tokio::test]
async fn credential_rotation_rejects_invalid_input_and_preserves_failed_save_and_sessions() {
    let (_temp, shared, headers) = fixture().await;
    let state_path = shared.manager.lock().await.store.dir.join("state.json");
    let before = std::fs::read(&state_path).unwrap();
    for input in [
        json!({"current_password":PASSWORD,"username":"invalid name","new_password":REPLACEMENT}),
        json!({"current_password":PASSWORD,"username":"admin","new_password":"short"}),
        json!({"current_password":PASSWORD,"username":"admin","new_password":"a".repeat(257)}),
        json!({"current_password":"a".repeat(257),"username":"admin","new_password":REPLACEMENT}),
    ] {
        assert_eq!(
            request(&shared, &headers, "POST", "/api/account/credentials", input)
                .await
                .unwrap_err()
                .0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
    let mut extra = rotation();
    extra["confirm_password"] = json!(REPLACEMENT);
    assert_eq!(
        request(&shared, &headers, "POST", "/api/account/credentials", extra)
            .await
            .unwrap_err()
            .1,
        "BAD_JSON"
    );
    let mut wrong = rotation();
    wrong["current_password"] = json!("wrong");
    let error = request(&shared, &headers, "POST", "/api/account/credentials", wrong)
        .await
        .unwrap_err();
    assert_eq!(error.0, StatusCode::FORBIDDEN);
    assert_eq!(error.1, "CURRENT_PASSWORD_INCORRECT");
    let original = state_path.with_extension("original");
    std::fs::rename(&state_path, &original).unwrap();
    std::fs::create_dir(&state_path).unwrap();
    assert_eq!(
        request(
            &shared,
            &headers,
            "POST",
            "/api/account/credentials",
            rotation()
        )
        .await
        .unwrap_err()
        .1,
        "INTERNAL"
    );
    assert_eq!(shared.active.lock().unwrap().sessions.len(), 1);
    assert_eq!(
        shared.manager.lock().await.saved.as_ref().unwrap().username,
        "admin"
    );
    std::fs::remove_dir(&state_path).unwrap();
    std::fs::rename(original, &state_path).unwrap();
    assert_eq!(std::fs::read(&state_path).unwrap(), before);
    assert_eq!(
        request(&shared, &headers, "GET", "/api/account", json!(null))
            .await
            .unwrap(),
        json!({"username":"admin"})
    );
    shared.manager.lock().await.terminal_shutdown(true).await;
}

#[tokio::test]
async fn credential_rotation_preserves_runtime_cache_and_configuration_envelope() {
    use crate::{ecs::Scope, protocol};
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query, ResponseCode},
        rr::{Name, RData, Record, RecordType, rdata::A},
    };
    let (_temp, shared, headers) = fixture().await;
    let manager = shared.manager.lock().await;
    let before = manager.saved.clone().unwrap();
    let resolver = manager.resolver().unwrap().clone();
    let cache = resolver.cache();
    let services = manager.services.clone();
    let filters = manager.filters.clone();
    let updates = manager.updates.clone();
    let generation = manager.status()["generation"].clone();
    let transport = shared.active.lock().unwrap().snapshot.clone();
    shared.session(&transport).unwrap();
    let mut query = Message::new(1, MessageType::Query, OpCode::Query);
    query.add_query(Query::query(
        Name::from_ascii("retained.test").unwrap(),
        RecordType::A,
    ));
    let mut answer = protocol::error_response(&query, ResponseCode::NoError);
    answer.add_answer(Record::from_rdata(
        Name::from_ascii("retained.test").unwrap(),
        300,
        RData::A(A::new(192, 0, 2, 1)),
    ));
    cache.insert_decision_if_epoch(
        &query,
        &answer,
        Scope::NoEcs,
        std::time::Instant::now(),
        cache.epoch(),
    );
    assert_eq!(cache.snapshot()["entries"], 1);
    let cache_epoch = cache.epoch();
    let filter_state = serde_json::to_value(filters.snapshot()).unwrap();
    let update_state = updates.view();
    let storage_status = serde_json::to_value(services.storage.status()).unwrap();
    drop(manager);
    assert_eq!(
        request(
            &shared,
            &headers,
            "POST",
            "/api/account/credentials",
            rotation()
        )
        .await
        .unwrap(),
        json!({"reauthentication_required":true})
    );
    assert!(shared.active.lock().unwrap().sessions.is_empty());
    let manager = shared.manager.lock().await;
    let next = manager.saved.as_ref().unwrap();
    assert_eq!(next.username, "replacement-admin");
    assert!(store::verify_password(&next.password_hash, REPLACEMENT));
    assert_ne!(next.password_hash, before.password_hash);
    assert_eq!(
        (next.revision, &next.toml, &next.previous),
        (before.revision, &before.toml, &before.previous)
    );
    let persisted = manager.store.read().unwrap().unwrap();
    assert_eq!(persisted.password_hash, next.password_hash);
    assert_eq!(manager.status()["generation"], generation);
    assert!(Arc::ptr_eq(&resolver, manager.resolver().unwrap()));
    assert!(Arc::ptr_eq(&cache, &manager.resolver().unwrap().cache()));
    assert!(Arc::ptr_eq(&services, &manager.services));
    assert!(Arc::ptr_eq(&filters, &manager.filters));
    assert!(Arc::ptr_eq(&updates, &manager.updates));
    assert!(Arc::ptr_eq(
        &transport,
        &shared.active.lock().unwrap().snapshot
    ));
    assert_eq!(cache.epoch(), cache_epoch);
    assert_eq!(cache.snapshot()["entries"], 1);
    assert_eq!(
        serde_json::to_value(filters.snapshot()).unwrap(),
        filter_state
    );
    assert_eq!(updates.view(), update_state);
    let after = serde_json::to_value(services.storage.status()).unwrap();
    for key in [
        "configured_revision",
        "applied_revision",
        "log_epoch",
        "totals_epoch",
        "history_epoch",
    ] {
        assert!(
            storage_status.get(key).is_some(),
            "unknown storage field {key}"
        );
        assert_eq!(after[key], storage_status[key]);
    }
    drop(manager);
    assert_eq!(
        request(&shared, &headers, "GET", "/api/account", json!(null))
            .await
            .unwrap_err()
            .0,
        StatusCode::UNAUTHORIZED
    );
    shared.manager.lock().await.terminal_shutdown(true).await;
}

#[tokio::test]
async fn credential_rotation_rejects_late_old_password_login_without_issuing_session() {
    let (_temp, shared, headers) = fixture().await;
    let (verified, resume) = shared.auth.pause_next_password_completion();
    let control = shared.clone();
    let login = tokio::spawn(async move {
        request(
            &control,
            &HeaderMap::new(),
            "POST",
            "/api/login",
            json!({"username":"admin","password":PASSWORD}),
        )
        .await
    });
    verified.await.unwrap();
    request(
        &shared,
        &headers,
        "POST",
        "/api/account/credentials",
        rotation(),
    )
    .await
    .unwrap();
    resume.send(()).unwrap();
    assert_eq!(login.await.unwrap().unwrap_err().1, "LOGIN_FAILED");
    assert!(shared.active.lock().unwrap().sessions.is_empty());
    shared.manager.lock().await.terminal_shutdown(true).await;
}

#[tokio::test]
async fn credential_rotation_preserves_configuration_completed_during_password_work() {
    let (_temp, shared, headers) = fixture().await;
    let (verified, resume) = shared.auth.pause_next_password_completion();
    let control = shared.clone();
    let caller_headers = headers.clone();
    let rotation = tokio::spawn(async move {
        request(
            &control,
            &caller_headers,
            "POST",
            "/api/account/credentials",
            rotation(),
        )
        .await
    });
    verified.await.unwrap();
    let source = shared
        .manager
        .lock()
        .await
        .saved
        .as_ref()
        .unwrap()
        .toml
        .clone();
    let next_source = format!("{source}\n[cache]\nmax_ttl_secs=120\n");
    request(
        &shared,
        &headers,
        "PUT",
        "/api/config",
        json!({"revision":2,"toml":next_source}),
    )
    .await
    .unwrap();
    resume.send(()).unwrap();
    rotation.await.unwrap().unwrap();
    let mut manager = shared.manager.lock().await;
    let saved = manager.saved.as_ref().unwrap();
    assert_eq!(saved.revision, 3);
    assert_eq!(saved.toml, next_source);
    assert_eq!(saved.previous.as_deref(), Some(source.as_str()));
    manager.terminal_shutdown(true).await;
}

#[tokio::test]
async fn credential_rotation_rechecks_session_after_hash_and_obeys_freeze() {
    let (_temp, shared, headers) = fixture().await;
    let (verified, resume) = shared.auth.pause_next_password_completion();
    let control = shared.clone();
    let caller_headers = headers.clone();
    let caller = tokio::spawn(async move {
        request(
            &control,
            &caller_headers,
            "POST",
            "/api/account/credentials",
            rotation(),
        )
        .await
    });
    verified.await.unwrap();
    request(
        &shared,
        &headers,
        "POST",
        "/api/account/credentials",
        rotation(),
    )
    .await
    .unwrap();
    resume.send(()).unwrap();
    assert_eq!(
        caller.await.unwrap().unwrap_err().0,
        StatusCode::UNAUTHORIZED
    );
    let transport = shared.active.lock().unwrap().snapshot.clone();
    let session = shared.session(&transport).unwrap();
    let mut headers = headers;
    headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&format!("parins_session_http={}", session.token)).unwrap(),
    );
    headers.insert(
        "x-parins-session",
        HeaderValue::from_str(&session.binding).unwrap(),
    );
    shared
        .manager
        .lock()
        .await
        .updates
        .frozen
        .store(true, std::sync::atomic::Ordering::Release);
    let input = json!({"current_password":REPLACEMENT,"username":"admin","new_password":PASSWORD});
    assert_eq!(
        request(&shared, &headers, "POST", "/api/account/credentials", input)
            .await
            .unwrap_err()
            .1,
        "update_in_progress"
    );
    assert_eq!(shared.active.lock().unwrap().sessions.len(), 1);
    shared.manager.lock().await.terminal_shutdown(true).await;
}

#[tokio::test]
async fn credential_rotation_protected_admission_rechecks_session_and_transport_after_wait() {
    for change_realm in [false, true] {
        let (_temp, shared, headers) = fixture().await;
        let transport = shared.active.lock().unwrap().snapshot.clone();
        shared.authorized(&headers, &transport).unwrap();
        let guard = shared.manager.lock().await;
        let rotating = request(
            &shared,
            &headers,
            "POST",
            "/api/account/credentials",
            rotation(),
        );
        tokio::pin!(rotating);
        assert!(matches!(
            futures_util::poll!(rotating.as_mut()),
            Poll::Pending
        ));
        if change_realm {
            let mut next = Snapshot::initial();
            next.realm = transport.realm + 1;
            shared.active.lock().unwrap().snapshot = Arc::new(next);
        } else {
            shared.active.lock().unwrap().sessions.clear();
        }
        drop(guard);
        assert_eq!(
            rotating.await.unwrap_err().1,
            if change_realm {
                "TRANSPORT_CHANGED"
            } else {
                "UNAUTHORIZED"
            }
        );
        assert_eq!(shared.mutation.available_permits(), 1);
        shared.manager.lock().await.terminal_shutdown(true).await;
    }
}

#[tokio::test]
async fn credential_rotation_rejects_old_session_paused_before_mutation_admission() {
    let (_temp, shared, headers) = fixture().await;
    let (checked, wait) = tokio::sync::oneshot::channel();
    let (resume, resumed) = tokio::sync::oneshot::channel();
    let control = shared.clone();
    let caller_headers = headers.clone();
    let caller = tokio::spawn(async move {
        let transport = control.active.lock().unwrap().snapshot.clone();
        control.authorized(&caller_headers, &transport).unwrap();
        checked.send(()).unwrap();
        resumed.await.unwrap();
        control.protected_mutation_permit(&caller_headers, &transport)
    });
    wait.await.unwrap();
    request(
        &shared,
        &headers,
        "POST",
        "/api/account/credentials",
        rotation(),
    )
    .await
    .unwrap();
    resume.send(()).unwrap();
    assert_eq!(
        caller.await.unwrap().unwrap_err().0,
        StatusCode::UNAUTHORIZED
    );
    shared.manager.lock().await.terminal_shutdown(true).await;
}

#[tokio::test]
async fn credential_rotation_same_values_still_replace_hash_and_revoke_sessions() {
    let (_temp, shared, headers) = fixture().await;
    let old_hash = shared
        .manager
        .lock()
        .await
        .saved
        .as_ref()
        .unwrap()
        .password_hash
        .clone();
    request(
        &shared,
        &headers,
        "POST",
        "/api/account/credentials",
        json!({
            "current_password":PASSWORD,"username":"admin","new_password":PASSWORD
        }),
    )
    .await
    .unwrap();
    let mut manager = shared.manager.lock().await;
    let saved = manager.saved.as_ref().unwrap();
    assert_ne!(saved.password_hash, old_hash);
    assert!(store::verify_password(&saved.password_hash, PASSWORD));
    assert!(shared.active.lock().unwrap().sessions.is_empty());
    manager.terminal_shutdown(true).await;
}

#[tokio::test]
async fn credential_rotation_keeps_admitted_filter_work_and_manual_update_request() {
    use crate::filter_subscriptions::service::WorkRequest;
    let (_temp, shared, headers) = fixture().await;
    let filters = shared.manager.lock().await.filters.clone();
    let transport = shared.active.lock().unwrap().snapshot.clone();
    let work = {
        let _permit = shared
            .protected_mutation_permit(&headers, &transport)
            .unwrap();
        filters
            .begin(WorkRequest::Refresh {
                config_revision: 2,
                source_id: None,
                automatic: true,
            })
            .await
            .unwrap()
            .work
            .unwrap()
    };
    let candidate = filters.execute(work).await.unwrap();
    request(&shared, &headers, "POST", "/api/updates/check", json!({}))
        .await
        .unwrap();
    let before = shared.manager.lock().await.updates.view();
    request(
        &shared,
        &headers,
        "POST",
        "/api/account/credentials",
        rotation(),
    )
    .await
    .unwrap();
    {
        let _permit = shared.mutation.acquire().await.unwrap();
        let manager = shared.manager.lock().await;
        assert!(
            !manager
                .updates
                .frozen
                .load(std::sync::atomic::Ordering::Acquire)
        );
        filters.commit(candidate).await.unwrap();
        assert_eq!(manager.updates.view(), before);
    }
    assert!(filters.snapshot().operation.is_none());
    assert_eq!(filters.snapshot().config_revision, 2);
    shared.manager.lock().await.terminal_shutdown(true).await;
}

#[tokio::test]
async fn operations_other_than_configuration_saves_need_no_client_revision() {
    let (_temp, shared, headers) = fixture().await;
    let post = |path: &'static str, body: Value| {
        let shared = shared.clone();
        let headers = headers.clone();
        async move { request(&shared, &headers, "POST", path, body).await }
    };
    for (path, body) in [
        ("/api/certificates/reload", json!({"revision":2})),
        (
            "/api/certificates/import",
            json!({"revision":2,"certificate_pem":"","private_key_pem":""}),
        ),
        (
            "/api/cache/invalidate",
            json!({"revision":2,"epoch":0,"all":true}),
        ),
        ("/api/query-log/clear", json!({"revision":2,"log_epoch":0})),
        ("/api/stats/reset", json!({"revision":2,"totals_epoch":0})),
        (
            "/api/stats/history/clear",
            json!({"revision":2,"history_epoch":0}),
        ),
        (
            "/api/updates/apply",
            json!({"plan_id":"p","expected_version":"9.0.0","config_revision":2}),
        ),
        (
            "/api/filter/subscriptions/refresh",
            json!({"config_revision":2,"source_id":null}),
        ),
    ] {
        assert_eq!(post(path, body).await.unwrap_err().1, "BAD_JSON", "{path}");
    }

    assert_eq!(
        post("/api/certificates/reload", json!({})).await.unwrap()["outcome"],
        "unchanged"
    );
    let import = post(
        "/api/certificates/import",
        json!({"certificate_pem":"x","private_key_pem":"y"}),
    )
    .await
    .unwrap_err();
    assert_eq!(import.0, StatusCode::UNPROCESSABLE_ENTITY);
    let status = request(&shared, &headers, "GET", "/api/status", json!(null))
        .await
        .unwrap();
    let cache_token = &status["cache"]["cache_token"];
    assert_eq!(
        post(
            "/api/cache/invalidate",
            json!({"cache_token":"obsolete-cache:0","all":true})
        )
        .await
        .unwrap_err()
        .1,
        "CACHE_EPOCH"
    );
    post(
        "/api/cache/invalidate",
        json!({"cache_token":cache_token,"all":true}),
    )
    .await
    .unwrap();
    let storage = &status["storage"];
    for (path, field) in [
        ("/api/query-log/clear", "log_epoch"),
        ("/api/stats/reset", "totals_epoch"),
        ("/api/stats/history/clear", "history_epoch"),
    ] {
        let cleared = post(path, json!({ field: storage[field] })).await.unwrap();
        assert!(cleared.get("revision").is_none(), "{path}");
    }
    let apply = post(
        "/api/updates/apply",
        json!({"plan_id":"p","expected_version":"9.0.0"}),
    )
    .await
    .unwrap_err();
    assert_ne!(apply.1, "BAD_JSON");
    assert_ne!(apply.1, "REVISION");

    let saved = request(&shared, &headers, "GET", "/api/config", json!(null))
        .await
        .unwrap();
    let stale = request(
        &shared,
        &headers,
        "PUT",
        "/api/config",
        json!({"toml":saved["toml"],"revision":1}),
    )
    .await
    .unwrap_err();
    assert_eq!((stale.0, stale.1), (StatusCode::CONFLICT, "REVISION"));
    shared.manager.lock().await.terminal_shutdown(true).await;
}

#[tokio::test]
async fn read_and_preview_endpoints_stay_lock_free_while_manager_is_locked() {
    use futures_util::FutureExt;

    let (_temp, shared, mut headers) = fixture().await;
    let transport = shared.active.lock().unwrap().snapshot.clone();
    let remote: SocketAddr = "192.0.2.50:12345".parse().unwrap();

    let throwaway = shared.session(&transport).unwrap();
    let mut logout_headers = HeaderMap::new();
    logout_headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:3000"));
    logout_headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&format!("parins_session_http={}", throwaway.token)).unwrap(),
    );
    logout_headers.insert(
        "x-parins-session",
        HeaderValue::from_str(&throwaway.binding).unwrap(),
    );

    let guard = shared.manager.lock().await;
    assert!(!crate::manage::turnstile::document_needs_widget(
        &shared,
        &transport,
        remote,
        &HeaderMap::new(),
    ));
    for (method, path, request_headers, body) in [
        ("GET", "/api/session", &headers, json!(null)),
        ("GET", "/api/login/options", &headers, json!(null)),
        ("POST", "/api/logout", &logout_headers, json!(null)),
        ("GET", "/api/account", &headers, json!(null)),
        ("GET", "/api/account/turnstile", &headers, json!(null)),
        ("GET", "/api/config", &headers, json!(null)),
        ("GET", "/api/status", &headers, json!(null)),
        (
            "POST",
            "/api/config/rollback/preview",
            &headers,
            json!({"revision": 2}),
        ),
    ] {
        request(&shared, request_headers, method, path, body)
            .now_or_never()
            .unwrap_or_else(|| panic!("{method} {path} must not block on Manager mutex"))
            .unwrap_or_else(|err| panic!("{method} {path} failed: {err:?}"));
    }

    let saved = request(&shared, &headers, "GET", "/api/config", json!(null))
        .now_or_never()
        .unwrap()
        .unwrap();
    tokio::time::timeout(
        std::time::Duration::from_millis(500),
        request(
            &shared,
            &headers,
            "POST",
            "/api/config/preview",
            json!({
                "toml": saved["toml"],
                "changes": {"query_timeout_ms": 250}
            }),
        ),
    )
    .await
    .expect("POST /api/config/preview must not block on Manager mutex")
    .unwrap();
    drop(guard);

    request(
        &shared,
        &headers,
        "POST",
        "/api/account/credentials",
        json!({
            "current_password": PASSWORD,
            "username": "operator",
            "new_password": REPLACEMENT
        }),
    )
    .await
    .unwrap();

    let session = shared.session(&transport).unwrap();
    headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&format!("parins_session_http={}", session.token)).unwrap(),
    );
    headers.insert(
        "x-parins-session",
        HeaderValue::from_str(&session.binding).unwrap(),
    );

    let guard = shared.manager.lock().await;
    let account = request(&shared, &headers, "GET", "/api/account", json!(null))
        .now_or_never()
        .unwrap()
        .unwrap();
    assert_eq!(account["username"], "operator");
    drop(guard);

    request(
        &shared,
        &headers,
        "POST",
        "/api/account/turnstile",
        json!({
            "current_password": REPLACEMENT,
            "turnstile": {
                "site_key": "1x00000000000000000000AA",
                "secret_key": "1x0000000000000000000000000000000AA"
            }
        }),
    )
    .await
    .unwrap();

    let session = shared.session(&transport).unwrap();
    headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&format!("parins_session_http={}", session.token)).unwrap(),
    );
    headers.insert(
        "x-parins-session",
        HeaderValue::from_str(&session.binding).unwrap(),
    );

    let guard = shared.manager.lock().await;
    assert!(crate::manage::turnstile::document_needs_widget(
        &shared,
        &transport,
        remote,
        &HeaderMap::new(),
    ));
    let mut remote_headers = HeaderMap::new();
    remote_headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:3000"));
    let mut cookie = None;
    let login_options = api(
        shared.clone(),
        transport.clone(),
        ApiRequest {
            peer: remote,
            method: "GET",
            path: "/api/login/options",
            headers: &remote_headers,
            body: &[],
        },
        &mut cookie,
    )
    .now_or_never()
    .expect("GET /api/login/options must not block on Manager mutex")
    .unwrap();
    assert_eq!(
        login_options["turnstile"]["site_key"],
        "1x00000000000000000000AA"
    );
    assert_eq!(login_options["turnstile_skipped"], false);
    let turnstile_view = request(
        &shared,
        &headers,
        "GET",
        "/api/account/turnstile",
        json!(null),
    )
    .now_or_never()
    .unwrap()
    .unwrap();
    assert_eq!(
        turnstile_view["turnstile"]["site_key"],
        "1x00000000000000000000AA"
    );
    assert_eq!(turnstile_view["turnstile"]["test_keys"], "pass");
    drop(guard);

    shared.manager.lock().await.terminal_shutdown(true).await;
}
