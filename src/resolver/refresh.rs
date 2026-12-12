//! Bounded background refresh for one cache generation.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    future::Future,
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use hickory_proto::op::Message;
use serde::Serialize;
use tokio::task::JoinSet;

use crate::config::PrefetchConfig;

#[derive(Default)]
pub(super) struct Refresh {
    state: Mutex<State>,
    drained: tokio::sync::Notify,
    scheduled: AtomicU64,
    success: AtomicU64,
    failure: AtomicU64,
    rejected_duplicate: AtomicU64,
    rejected_cooldown: AtomicU64,
    rejected_budget: AtomicU64,
    cancelled_fill_rejected: AtomicU64,
}

#[derive(Clone, Copy)]
pub(super) enum Purpose {
    Prefetch,
    Fill,
}

#[derive(Default)]
struct State {
    closed: bool,
    tasks: JoinSet<()>,
    active: HashSet<Vec<u8>>,
    cooldown: HashMap<Vec<u8>, Instant>,
    starts: VecDeque<Instant>,
}

#[derive(Serialize)]
pub struct Snapshot {
    pub active: usize,
    pub scheduled: u64,
    pub success: u64,
    pub failure: u64,
    pub rejected_duplicate: u64,
    pub rejected_cooldown: u64,
    pub rejected_budget: u64,
    pub cancelled_fill_rejected: u64,
}

impl Refresh {
    pub(super) fn snapshot(&self) -> Snapshot {
        let state = self.state.lock().expect("refresh state poisoned");
        Snapshot {
            active: state.active.len(),
            scheduled: self.scheduled.load(Relaxed),
            success: self.success.load(Relaxed),
            failure: self.failure.load(Relaxed),
            rejected_duplicate: self.rejected_duplicate.load(Relaxed),
            rejected_cooldown: self.rejected_cooldown.load(Relaxed),
            rejected_budget: self.rejected_budget.load(Relaxed),
            cancelled_fill_rejected: self.cancelled_fill_rejected.load(Relaxed),
        }
    }

    pub(super) fn schedule<F>(
        self: &Arc<Self>,
        query: &Message,
        epoch: u64,
        config: &PrefetchConfig,
        purpose: Purpose,
        work: impl FnOnce() -> F,
    ) where
        F: Future<Output = bool> + Send + 'static,
    {
        let Some(mut key) = crate::protocol::canonical_work_key(query) else {
            return;
        };
        key.extend_from_slice(&epoch.to_be_bytes());
        let now = Instant::now();
        let mut state = self.state.lock().expect("refresh state poisoned");
        while state.tasks.try_join_next().is_some() {}
        state.cooldown.retain(|_, until| *until > now);
        while state
            .starts
            .front()
            .is_some_and(|start| now.duration_since(*start) >= Duration::from_secs(1))
        {
            state.starts.pop_front();
        }
        if state.closed {
            return;
        }
        let rejected = if state.active.contains(&key) {
            Some(&self.rejected_duplicate)
        } else if state.cooldown.contains_key(&key) {
            Some(&self.rejected_cooldown)
        } else if state.active.len() >= config.max_inflight
            || state.starts.len() >= config.rate_per_sec as usize
        {
            Some(&self.rejected_budget)
        } else {
            None
        };
        if let Some(reason) = rejected {
            match purpose {
                Purpose::Prefetch => reason,
                Purpose::Fill => &self.cancelled_fill_rejected,
            }
            .fetch_add(1, Relaxed);
            return;
        }
        state.active.insert(key.clone());
        state.starts.push_back(now);
        self.scheduled.fetch_add(1, Relaxed);
        drop(state);
        let done = Arc::new(Completion {
            owner: Arc::downgrade(self),
            key,
            backoff: Duration::from_secs(config.backoff_secs),
            capacity: config.max_inflight.saturating_mul(8).clamp(64, 4096),
            result: OnceLock::new(),
        });
        let work = work();
        let runtime = tokio::runtime::Handle::current();
        let mut state = self.state.lock().expect("refresh state poisoned");
        if !state.closed {
            let completion = Arc::clone(&done);
            state.tasks.spawn_on(
                async move {
                    let _ = completion.result.set(work.await);
                },
                &runtime,
            );
        }
        drop(state);
    }

    pub(super) fn cancel(&self) {
        let mut state = self.state.lock().expect("refresh state poisoned");
        state.closed = true;
        state.tasks.abort_all();
    }

    pub(super) async fn shutdown(&self) {
        let mut tasks = {
            let mut state = self.state.lock().expect("refresh state poisoned");
            state.closed = true;
            state.tasks.abort_all();
            std::mem::take(&mut state.tasks)
        };
        while tasks.join_next().await.is_some() {}
        loop {
            let notified = self.drained.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self
                .state
                .lock()
                .expect("refresh state poisoned")
                .active
                .is_empty()
            {
                break;
            }
            notified.await;
        }
    }
}

struct Completion {
    owner: Weak<Refresh>,
    key: Vec<u8>,
    backoff: Duration,
    capacity: usize,
    result: OnceLock<bool>,
}

impl Drop for Completion {
    fn drop(&mut self) {
        let Some(owner) = self.owner.upgrade() else {
            return;
        };
        let mut state = owner.state.lock().expect("refresh state poisoned");
        state.active.remove(&self.key);
        match self.result.get().copied() {
            Some(true) => {
                owner.success.fetch_add(1, Relaxed);
            }
            Some(false) => {
                owner.failure.fetch_add(1, Relaxed);
                if !state.closed {
                    if state.cooldown.len() >= self.capacity
                        && let Some(oldest) = state
                            .cooldown
                            .iter()
                            .min_by_key(|(_, until)| **until)
                            .map(|(key, _)| key.clone())
                    {
                        state.cooldown.remove(&oldest);
                    }
                    state
                        .cooldown
                        .insert(self.key.clone(), Instant::now() + self.backoff);
                }
            }
            None => {}
        }
        let empty = state.active.is_empty();
        drop(state);
        if empty {
            owner.drained.notify_waiters();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::{MessageType, OpCode, Query},
        rr::{Name, RecordType},
    };
    use std::sync::atomic::AtomicBool;

    struct Dropped(Arc<AtomicBool>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Relaxed);
        }
    }

    fn query(name: &str) -> Message {
        let mut query = Message::new(0, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        query
    }

    fn counts(refresh: &Refresh) -> [u64; 4] {
        let s = refresh.snapshot();
        [
            s.rejected_duplicate,
            s.rejected_cooldown,
            s.rejected_budget,
            s.cancelled_fill_rejected,
        ]
    }

    #[tokio::test]
    async fn rejections_are_counted_by_reason_and_fills_on_their_own() {
        let refresh = Arc::new(Refresh::default());
        let config = PrefetchConfig {
            max_inflight: 2,
            ..PrefetchConfig::default()
        };
        let pending = || std::future::pending::<bool>();
        let refused = || async { panic!("rejected work must not start") };
        refresh.schedule(&query("a.test."), 0, &config, Purpose::Prefetch, pending);
        refresh.schedule(&query("a.test."), 0, &config, Purpose::Prefetch, refused);
        assert_eq!(counts(&refresh), [1, 0, 0, 0]);
        refresh.schedule(&query("b.test."), 0, &config, Purpose::Prefetch, || async {
            false
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            while refresh.snapshot().failure == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("failed refresh completes");
        refresh.schedule(&query("b.test."), 0, &config, Purpose::Prefetch, refused);
        assert_eq!(counts(&refresh), [1, 1, 0, 0]);
        refresh.schedule(&query("b.test."), 1, &config, Purpose::Prefetch, pending);
        refresh.schedule(&query("c.test."), 0, &config, Purpose::Prefetch, refused);
        assert_eq!(counts(&refresh), [1, 1, 1, 0]);
        refresh.schedule(&query("c.test."), 0, &config, Purpose::Fill, refused);
        refresh.schedule(&query("a.test."), 0, &config, Purpose::Fill, refused);
        assert_eq!(counts(&refresh), [1, 1, 1, 2]);
        let snapshot = refresh.snapshot();
        assert_eq!((snapshot.active, snapshot.scheduled), (2, 3));

        let refresh = Arc::new(Refresh::default());
        let config = PrefetchConfig {
            rate_per_sec: 1,
            ..PrefetchConfig::default()
        };
        refresh.schedule(&query("a.test."), 0, &config, Purpose::Prefetch, pending);
        refresh.schedule(&query("b.test."), 0, &config, Purpose::Prefetch, refused);
        assert_eq!(counts(&refresh), [0, 0, 1, 0]);
        refresh.cancel();
    }

    #[tokio::test]
    async fn panicking_work_factory_releases_its_admission() {
        let refresh = Arc::new(Refresh::default());
        let config = PrefetchConfig::default();
        let query = query("panic.test.");
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            refresh.schedule(
                &query,
                0,
                &config,
                Purpose::Prefetch,
                || -> std::future::Pending<bool> {
                    assert_eq!(refresh.snapshot().active, 1);
                    panic!("work factory failed");
                },
            );
        }));
        assert!(panic.is_err());
        assert_eq!(refresh.snapshot().active, 0);
        assert_eq!(refresh.snapshot().failure, 0);
        refresh.schedule(&query, 0, &config, Purpose::Prefetch, || async { true });
        tokio::task::yield_now().await;
        assert_eq!(refresh.snapshot().success, 1);
    }

    #[test]
    fn runtime_shutdown_drops_an_unpolled_task_and_releases_admission() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let handle = runtime.handle().clone();
        drop(runtime);
        let _entered = handle.enter();
        let refresh = Arc::new(Refresh::default());
        let dropped = Arc::new(AtomicBool::new(false));
        let guard = Dropped(dropped.clone());
        refresh.schedule(
            &query("unpolled.test."),
            0,
            &PrefetchConfig::default(),
            Purpose::Prefetch,
            || async move {
                drop(guard);
                panic!("a closed runtime must not poll the future");
            },
        );
        assert!(dropped.load(Relaxed));
        let snapshot = refresh.snapshot();
        assert_eq!(
            (snapshot.active, snapshot.scheduled, snapshot.failure),
            (0, 1, 0)
        );
    }

    #[tokio::test]
    async fn cancel_and_owner_drop_destroy_pending_network_work() {
        for drop_owner in [false, true] {
            let refresh = Arc::new(Refresh::default());
            let query = query("cancel.test.");
            let dropped = Arc::new(AtomicBool::new(false));
            let guard = Dropped(dropped.clone());
            let (started, ready) = tokio::sync::oneshot::channel();
            let config = PrefetchConfig::default();
            refresh.schedule(&query, 0, &config, Purpose::Prefetch, || async move {
                let _guard = guard;
                let _ = started.send(());
                std::future::pending::<bool>().await
            });
            ready.await.unwrap();
            if drop_owner {
                drop(refresh);
            } else {
                refresh.cancel();
                refresh.shutdown().await;
                assert_eq!(refresh.snapshot().active, 0);
                assert_eq!(refresh.snapshot().failure, 0);
                refresh.schedule(&query, 0, &config, Purpose::Prefetch, || async {
                    panic!("a closed owner must not start work");
                });
                assert_eq!(refresh.snapshot().scheduled, 1);
                assert_eq!(counts(&refresh), [0; 4]);
            }
            tokio::time::timeout(Duration::from_secs(1), async {
                while !dropped.load(Relaxed) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("cancel drops pending network future");
        }
    }

    #[tokio::test]
    async fn shutdown_covers_the_refresh_being_retired_and_keeps_replacements_closed() {
        use crate::{config::Config, resolver::Resolver};
        let config = Config::parse(include_str!("../../parins.example.toml")).unwrap();
        let resolver = Resolver::from_config(&config);
        let old = resolver.generation().clone();
        let q = query("handover.test.");
        old.refresh.schedule(
            &q,
            0,
            &config.cache.prefetch,
            Purpose::Prefetch,
            std::future::pending,
        );
        assert_eq!(old.refresh.snapshot().active, 1);

        std::thread::scope(|scope| {
            let state = old.refresh.state.lock().unwrap();
            let replace = scope.spawn(|| resolver.replace_cache(config.cache.clone()));
            let deadline = Instant::now() + Duration::from_secs(2);
            while Arc::ptr_eq(&old.cache, &resolver.cache()) {
                assert!(Instant::now() < deadline);
                std::thread::yield_now();
            }
            // The new cache is visible, but shutdown cannot sample a partial handover.
            assert!(resolver.refresh_lifecycle.try_lock().is_err());
            drop(state);
            replace.join().unwrap();
        });
        resolver.shutdown_refresh().await;
        assert_eq!(old.refresh.snapshot().active, 0);
        resolver.replace_cache(config.cache.clone());
        let current = resolver.generation().clone();
        current.refresh.schedule(
            &q,
            0,
            &config.cache.prefetch,
            Purpose::Prefetch,
            std::future::pending,
        );
        assert_eq!(current.refresh.snapshot().scheduled, 0);
    }

    #[tokio::test]
    async fn shutdown_waits_for_concurrent_schedule_work_factory_to_drain() {
        let refresh = Arc::new(Refresh::default());
        let config = PrefetchConfig::default();
        let handle = tokio::runtime::Handle::current();
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(0);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(0);
        let scheduler = std::thread::spawn({
            let refresh = Arc::clone(&refresh);
            let q = query("race.test.");
            move || {
                let _guard = handle.enter();
                refresh.schedule(&q, 0, &config, Purpose::Prefetch, move || {
                    entered_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    std::future::pending::<bool>()
                });
            }
        });
        entered_rx.recv().unwrap();
        let shutdown = tokio::spawn({
            let refresh = Arc::clone(&refresh);
            async move { refresh.shutdown().await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!shutdown.is_finished());
        assert_eq!(refresh.snapshot().active, 1);
        release_tx.send(()).unwrap();
        scheduler.join().unwrap();
        tokio::time::timeout(Duration::from_secs(2), shutdown)
            .await
            .expect("shutdown completes after active work drains")
            .unwrap();
        assert_eq!(refresh.snapshot().active, 0);
    }
}
