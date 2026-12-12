//! Read-only management observation, independent of the configuration mutex.
use super::{Active, updates::Coordinator};
use crate::filter_subscriptions::service::Service;
use crate::{
    cache::persistence::SnapshotReport,
    config::{Config, UpdatesConfig},
    resolver::Resolver,
    runtime_health::State as HealthState,
    runtime_services::RuntimeServices,
    server::{ListenerKind, Listeners},
};
use serde_json::{Value, json};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex, RwLock, Weak},
    time::Instant,
};

#[derive(Clone)]
pub(super) struct Running {
    pub resolver: Weak<Resolver>,
    pub listen: SocketAddr,
    pub doh_listen: Option<SocketAddr>,
    pub listeners: Arc<Listeners>,
    pub started: Instant,
}

#[derive(Clone)]
pub(super) struct CommittedSaved {
    pub username: String,
    pub toml: String,
    pub previous: Option<String>,
    pub revision: u64,
    pub updates: UpdatesConfig,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct CommittedTurnstile {
    pub site_key: String,
    pub test_keys: Option<&'static str>,
}

#[derive(Clone, Default)]
pub(super) struct CommittedView {
    pub phase: Phase,
    pub saved: Option<Arc<CommittedSaved>>,
    pub turnstile: Option<CommittedTurnstile>,
    pub generation: u64,
    pub last_error: Option<String>,
    pub rollback_error: Option<String>,
    pub cache_report: SnapshotReport,
    pub last_reload: Option<Value>,
    pub running: Option<Running>,
}

impl CommittedView {
    pub fn revision(&self) -> u64 {
        self.saved.as_ref().map_or(0, |s| s.revision)
    }

    pub fn dns_ready(&self, health: &crate::runtime_health::Snapshot) -> bool {
        self.phase == Phase::Stable && self.resolver(health).is_some() && health.ready
    }

    fn resolver(&self, health: &crate::runtime_health::Snapshot) -> Option<Arc<Resolver>> {
        self.running
            .as_ref()
            .filter(|_| {
                health.generation == self.generation
                    && (health.ready || health.state == HealthState::Degraded)
            })
            .and_then(|running| running.resolver.upgrade())
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Phase {
    #[default]
    Stable,
    Starting,
    Stopping,
}

pub(super) struct Observation {
    pub store_dir: PathBuf,
    address: SocketAddr,
    pub services: Arc<RuntimeServices>,
    pub filters: Arc<Service>,
    pub updates: Arc<Coordinator>,
    active: Arc<Mutex<Active>>,
    view: RwLock<Arc<CommittedView>>,
}

impl Observation {
    pub fn new(
        store_dir: PathBuf,
        address: SocketAddr,
        services: Arc<RuntimeServices>,
        active: Arc<Mutex<Active>>,
        filters: Arc<Service>,
        updates: Arc<Coordinator>,
    ) -> Arc<Self> {
        Arc::new(Self {
            store_dir,
            address,
            services,
            active,
            filters,
            updates,
            view: RwLock::new(Arc::new(CommittedView::default())),
        })
    }

    pub fn publish(&self, view: CommittedView) {
        *self.view.write().expect("management observation") = Arc::new(view);
    }

    pub fn snapshot(&self) -> Arc<CommittedView> {
        Arc::clone(&self.view.read().expect("management observation"))
    }

    #[cfg(test)]
    pub fn with_updates(&self, updates: Arc<Coordinator>) -> Arc<Self> {
        Arc::new(Self {
            store_dir: self.store_dir.clone(),
            address: self.address,
            services: self.services.clone(),
            filters: self.filters.clone(),
            updates,
            active: self.active.clone(),
            view: RwLock::new(self.snapshot()),
        })
    }

    pub fn running_resolver(&self) -> Option<Arc<Resolver>> {
        let view = self.snapshot();
        view.resolver(&self.services.health.snapshot())
    }

    pub fn transport_change(&self, toml: &str, request_host: &str) -> anyhow::Result<Value> {
        let config = Config::parse_in(toml, &self.store_dir)?;
        self.transport_change_for(&config, request_host)
    }

    pub fn transport_change_for(
        &self,
        config: &Config,
        request_host: &str,
    ) -> anyhow::Result<Value> {
        let candidate = super::Snapshot::describe(config, self.address)?;
        let current = self.active.lock().unwrap().snapshot.clone();
        Ok(current.change(&candidate, request_host, self.address))
    }

    pub fn status(&self) -> Value {
        let view = self.snapshot();
        self.render(&view)
    }

    pub fn render(&self, view: &CommittedView) -> Value {
        let mut health = self.services.health.snapshot();
        let phase = if view.phase == Phase::Stable && health.generation != view.generation {
            Phase::Starting
        } else {
            view.phase
        };
        let resolver = view.resolver(&health);
        let running = view.running.as_ref().filter(|_| resolver.is_some());
        let cache = resolver.as_ref().map(|r| r.cache());
        health.ready &= phase == Phase::Stable;
        let transport = self.active.lock().unwrap().snapshot.clone();
        let mut certificates = transport
            .certificates
            .as_ref()
            .map(|set| json!(set.summary()))
            .unwrap_or_else(|| json!({"certificate_generation":0,"roles":[]}));
        certificates["last_reload"] = json!(view.last_reload);
        json!({
            "running": running.is_some(),
            "lifecycle_phase": phase,
            "last_error": if phase != Phase::Stable { None }
            else if view.running.is_some() && running.is_none() {
                Some("DNS task exited; restarting automatically".to_string())
            } else { view.last_error.clone() },
            "revision": view.revision(),
            "rollback_unavailable": view.rollback_error,
            "resolution_mode": resolver.as_ref().map(|r| r.resolution_mode()),
            "metrics": self.services.metrics.snapshot(), "metrics_scope":"process",
            "dns_health": health,
            "diagnostics": {"cache":cache.as_ref().map(|c| c.diagnostics_snapshot()),"quic":self.services.metrics.quic.snapshot(),"upstreams":resolver.as_ref().and_then(|r| r.upstream_diagnostics()),"recursion":resolver.as_ref().and_then(|r| r.recursion_diagnostics())},
            "certificates": certificates,
            "storage": self.services.storage.status(),
            "cache_persistence": view.cache_report,
            "listen": running.filter(|r| r.listeners.serving(ListenerKind::Dns)).map(|r| r.listen.to_string()),
            "listeners": running.map(|r| r.listeners.snapshot()),
            "doh_listen": running.filter(|r| r.listeners.serving(ListenerKind::Doh)).and_then(|r| r.doh_listen).map(|a| a.to_string()),
            "doh_http3": running.is_some_and(|r| r.listeners.serving(ListenerKind::Doh3)),
            "uptime_seconds": running.map(|r| r.started.elapsed().as_secs()),
            "generation": view.generation,
            "cache": cache.as_ref().map(|c| c.snapshot()),
            "refresh": resolver.as_ref().map(|r| r.refresh_snapshot()),
            "transport": transport.view(),
        })
    }
}
