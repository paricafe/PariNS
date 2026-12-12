//! Startup configuration.

use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeImpact {
    UpdatesOnly,
    Hot { replace_cache: bool },
    Restart,
}

impl ChangeImpact {
    pub fn restart_required(self) -> bool {
        self == Self::Restart
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    pub upstreams: crate::upstreams::Settings,
    #[serde(default)]
    pub resolution: ResolutionConfig,
    #[serde(default)]
    pub recursion: crate::recursion::Settings,
    #[serde(default)]
    pub query_log: crate::query_log::Settings,
    #[serde(default)]
    pub storage: crate::storage::Settings,
    #[serde(default)]
    pub statistics: crate::storage::StatisticsSettings,
    #[serde(default)]
    pub updates: UpdatesConfig,
    pub query_timeout_ms: u64,
    pub tcp_io_timeout_ms: u64,
    pub shutdown_grace_ms: u64,
    pub max_inflight: usize,
    pub max_tcp_connections: usize,
    #[serde(default)]
    pub source_limits: crate::limits::Settings,
    #[serde(default)]
    pub ecs: EcsConfig,
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default, skip_serializing)]
    pub filter: crate::policy::LocalRules,
    #[serde(default)]
    pub filter_subscriptions: crate::filter_subscriptions::settings::Settings,
    #[serde(default)]
    pub coalescing: CoalescingConfig,
    #[serde(default)]
    pub metrics: MetricsConfig,
    #[serde(default)]
    pub dot: Option<crate::tls::ListenerConfig>,
    #[serde(default)]
    pub doh: Option<DohConfig>,
    #[serde(default)]
    pub doq: Option<crate::tls::ListenerConfig>,
    #[serde(default)]
    pub web: Option<WebConfig>,
    #[serde(default)]
    pub filter_file: Option<PathBuf>,
    #[serde(default)]
    pub admin_listen: Option<SocketAddr>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ResolutionConfig {
    pub mode: ResolutionMode,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ResolutionMode {
    #[default]
    Forward,
    Recursive,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct UpdatesConfig {
    pub auto_check: bool,
    pub check_interval_hours: u16,
}

impl Default for UpdatesConfig {
    fn default() -> Self {
        Self {
            auto_check: true,
            check_interval_hours: 6,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WebConfig {
    pub public_host: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DohConfig {
    pub listen: SocketAddr,
    #[serde(flatten)]
    pub files: crate::tls::TlsFiles,
    #[serde(default)]
    pub http3: bool,
}

pub fn public_host(value: &str) -> Result<String> {
    ensure!(
        !value.is_empty() && value == value.trim(),
        "web.public_host must be one domain or IP"
    );
    if let Ok(ip) = value.parse::<IpAddr>() {
        ensure!(
            !ip.is_unspecified() && !ip.is_multicast(),
            "web.public_host must be a concrete IP"
        );
        return Ok(ip.to_string());
    }
    ensure!(
        !value.contains(['/', ':', '@', '[', ']', '*', '?', '#', '\\']) && !value.ends_with('.'),
        "web.public_host must be one domain or IP without a port or scheme"
    );
    let name = idna::domain_to_ascii_strict(value)
        .map_err(|_| anyhow::anyhow!("web.public_host is not a valid domain"))?
        .to_ascii_lowercase();
    ensure!(
        name.len() <= 253
            && name.split('.').all(|part| !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')),
        "web.public_host is not a valid domain"
    );
    Ok(name)
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsConfig {
    pub interval_secs: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct CoalescingConfig {
    pub enabled: bool,
    pub max_groups: usize,
    pub max_waiters: usize,
}

impl Default for CoalescingConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_groups: 128,
            max_waiters: 64,
        }
    }
}

pub(crate) const MAX_CACHE_ENTRIES: usize = 16 * 1024 * 1024;
const MAX_CACHE_BYTES: usize = 64 * 1024 * 1024 * 1024;
const MAX_CACHE_TTL_SECS: u32 = 604_800;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct CacheConfig {
    pub persistence: CachePersistenceConfig,
    pub enabled: bool,
    pub max_entries: usize,
    pub max_bytes: usize,
    pub max_variants: usize,
    pub max_ttl_secs: u32,
    pub negative_ttl_cap_secs: u32,
    pub servfail_ttl_secs: u32,
    pub shards: usize,
    pub negative_percent: u8,
    pub prefetch: PrefetchConfig,
    pub stale: StaleConfig,
    pub ecs_sharing: EcsSharingConfig,
    pub rules: Vec<CacheRule>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct CachePersistenceConfig {
    pub enabled: bool,
    pub max_bytes: usize,
}

impl Default for CachePersistenceConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_bytes: 256 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct PrefetchConfig {
    pub enabled: bool,
    pub min_hits: u64,
    pub remaining_percent: u8,
    pub max_inflight: usize,
    pub rate_per_sec: u32,
    pub backoff_secs: u64,
}

impl Default for PrefetchConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_hits: 1,
            remaining_percent: 25,
            max_inflight: 32,
            rate_per_sec: 100,
            backoff_secs: 5,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct StaleConfig {
    pub enabled: bool,
    pub retention_secs: u64,
    pub reply_ttl_secs: u32,
}

impl Default for StaleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            retention_secs: 300,
            reply_ttl_secs: 30,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct EcsSharingConfig {
    pub enabled: bool,
    pub min_networks: u8,
    pub revoke_cooldown_secs: u64,
}

impl Default for EcsSharingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_networks: 3,
            revoke_cooldown_secs: 3600,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct CacheRule {
    pub name: String,
    pub suffix: bool,
    pub qtype: Option<String>,
    pub bypass: bool,
    pub max_ttl_secs: Option<u32>,
    pub negative_ttl_cap_secs: Option<u32>,
    pub prefetch: Option<bool>,
    pub stale: Option<bool>,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            persistence: CachePersistenceConfig::default(),
            enabled: true,
            max_entries: 262_144,
            max_bytes: 256 * 1024 * 1024,
            max_variants: 64,
            max_ttl_secs: 86_400,
            negative_ttl_cap_secs: 900,
            servfail_ttl_secs: 30,
            shards: 16,
            negative_percent: 20,
            prefetch: PrefetchConfig::default(),
            stale: StaleConfig::default(),
            ecs_sharing: EcsSharingConfig::default(),
            rules: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct EcsConfig {
    pub enabled: bool,
    pub ipv4_prefix: u8,
    pub ipv6_prefix: u8,
}

impl Default for EcsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ipv4_prefix: 24,
            ipv6_prefix: 56,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read config {}", path.display()))?;
        let base = path.parent().unwrap_or(Path::new("."));
        Self::parse_in(&text, base)
    }

    pub fn parse_in(text: &str, base: &Path) -> Result<Self> {
        let mut config = Self::parse(text)?;
        if let Some(file) = &mut config.filter_file
            && file.is_relative()
        {
            *file = base.join(&*file);
        }
        for files in [
            config.dot.as_mut().map(|v| &mut v.files),
            config.doh.as_mut().map(|v| &mut v.files),
            config.doq.as_mut().map(|v| &mut v.files),
        ]
        .into_iter()
        .flatten()
        {
            for file in [&mut files.cert_file, &mut files.key_file] {
                if file.is_relative() {
                    *file = base.join(&*file);
                }
            }
        }
        if let Some(file) = config.upstreams.ca_file.as_mut()
            && file.is_relative()
        {
            *file = base.join(&*file);
        }
        Ok(config)
    }

    pub fn check_files(&self) -> Result<()> {
        crate::tls::CertificateSet::prepare(self.certificate_sources())?;
        self.check_non_identity_files()
    }

    pub fn certificate_sources(&self) -> crate::tls::CertificateSources {
        crate::tls::CertificateSources {
            dot: self.dot.as_ref().map(|v| v.files.clone()),
            doh: self.doh.as_ref().map(|v| v.files.clone()),
            doq: self.doq.as_ref().map(|v| v.files.clone()),
            doh_public_host: None,
        }
    }

    pub fn check_non_identity_files(&self) -> Result<()> {
        crate::upstreams::Pool::new(&self.upstreams, self)?;
        Ok(())
    }

    pub fn load_policy(&self) -> Result<crate::policy::Policy> {
        self.local_policy_source().compile(
            crate::filter_subscriptions::service::policy_limits(&self.filter_subscriptions, 0)?,
            || Ok(()),
        )
    }
    pub fn local_policy_source(&self) -> crate::policy::LocalPolicySource {
        match &self.filter_file {
            Some(path) => crate::policy::LocalPolicySource::File(path.clone()),
            None => crate::policy::LocalPolicySource::Inline(self.filter.clone()),
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        let config: Self = toml::from_str(text).context("invalid TOML configuration")?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        self.filter_subscriptions.validate()?;
        ensure!(
            (1..=168).contains(&self.updates.check_interval_hours),
            "updates.check_interval_hours must be 1..=168"
        );
        if let Some(web) = &self.web {
            public_host(&web.public_host)?;
        }
        crate::storage::RuntimeSettings::from_config(self).validate()?;
        ensure!(
            (1024 * 1024..=MAX_CACHE_BYTES).contains(&self.cache.persistence.max_bytes),
            "cache.persistence.max_bytes must be 1 MiB..=64 GiB"
        );
        self.upstreams.validate(self)?;
        self.recursion.validate()?;
        self.source_limits.validate()?;
        if let Some(address) = self.admin_listen {
            ensure!(address.ip().is_loopback(), "admin_listen must be loopback");
        }
        ensure!(
            self.metrics.interval_secs <= 3600,
            "metrics.interval_secs must be in 0..=3600"
        );
        ensure!(
            (1..=65536).contains(&self.coalescing.max_groups)
                && (1..=65536).contains(&self.coalescing.max_waiters),
            "invalid coalescing limits"
        );
        ensure!(
            (1..=MAX_CACHE_ENTRIES).contains(&self.cache.max_entries),
            "cache.max_entries must be in 1..=16777216"
        );
        ensure!(
            (512..=MAX_CACHE_BYTES).contains(&self.cache.max_bytes),
            "cache.max_bytes must be in 512..=68719476736"
        );
        ensure!(
            (1..=4096).contains(&self.cache.max_variants)
                && self.cache.max_variants <= self.cache.max_entries,
            "invalid cache.max_variants"
        );
        ensure!(
            (1..=MAX_CACHE_TTL_SECS).contains(&self.cache.max_ttl_secs)
                && (1..=MAX_CACHE_TTL_SECS).contains(&self.cache.negative_ttl_cap_secs),
            "cache TTL caps must be in 1..=604800"
        );
        ensure!(
            self.cache.servfail_ttl_secs <= 300,
            "cache.servfail_ttl_secs must be in 0..=300"
        );
        ensure!(
            (1..=256).contains(&self.cache.shards),
            "cache.shards must be in 1..=256"
        );
        ensure!(
            self.cache.negative_percent <= 90,
            "cache.negative_percent must be in 0..=90"
        );
        let prefetch = &self.cache.prefetch;
        ensure!(
            (1..=1_000_000).contains(&prefetch.min_hits)
                && (1..=90).contains(&prefetch.remaining_percent)
                && (1..=4096).contains(&prefetch.max_inflight)
                && (1..=100_000).contains(&prefetch.rate_per_sec)
                && (1..=86_400).contains(&prefetch.backoff_secs),
            "invalid cache.prefetch limits"
        );
        ensure!(
            (1..=2_592_000).contains(&self.cache.stale.retention_secs)
                && (1..=3600).contains(&self.cache.stale.reply_ttl_secs),
            "invalid cache.stale limits"
        );
        ensure!(
            (2..=64).contains(&self.cache.ecs_sharing.min_networks)
                && (60..=2_592_000).contains(&self.cache.ecs_sharing.revoke_cooldown_secs),
            "invalid cache.ecs_sharing limits"
        );
        ensure!(
            self.cache.rules.len() <= 4096,
            "cache.rules exceeds 4096 rules"
        );
        for rule in &self.cache.rules {
            ensure!(
                !rule.name.is_empty()
                    && rule.name.len() <= 253
                    && hickory_proto::rr::Name::from_ascii(&rule.name).is_ok(),
                "invalid cache rule name"
            );
            if let Some(kind) = &rule.qtype {
                ensure!(
                    kind.parse::<hickory_proto::rr::RecordType>().is_ok(),
                    "invalid cache rule qtype"
                );
            }
            ensure!(
                [rule.max_ttl_secs, rule.negative_ttl_cap_secs]
                    .into_iter()
                    .flatten()
                    .all(|ttl| (1..=MAX_CACHE_TTL_SECS).contains(&ttl)),
                "invalid cache rule TTL cap"
            );
        }
        ensure!(
            self.ecs.ipv4_prefix <= 32 && self.ecs.ipv6_prefix <= 128,
            "invalid ECS prefix limit"
        );
        for (name, value) in [
            ("query_timeout_ms", self.query_timeout_ms),
            ("tcp_io_timeout_ms", self.tcp_io_timeout_ms),
            ("shutdown_grace_ms", self.shutdown_grace_ms),
        ] {
            ensure!((1..=60_000).contains(&value), "{name} must be in 1..=60000");
        }
        for (name, value) in [
            ("max_inflight", self.max_inflight),
            ("max_tcp_connections", self.max_tcp_connections),
        ] {
            ensure!((1..=65_536).contains(&value), "{name} must be in 1..=65536");
        }
        Ok(())
    }

    pub fn classify_change(&self, next: &Self, running: bool) -> ChangeImpact {
        let (self_restart, self_hot, self_cache, _self_updates) = self.change_partitions();
        let (next_restart, next_hot, next_cache, _next_updates) = next.change_partitions();
        if self_restart != next_restart {
            return ChangeImpact::Restart;
        }
        let replace_cache = self_cache != next_cache;
        let hot_changed = replace_cache || self_hot != next_hot;
        if !hot_changed {
            return ChangeImpact::UpdatesOnly;
        }
        if running {
            ChangeImpact::Hot { replace_cache }
        } else {
            ChangeImpact::Restart
        }
    }

    fn change_partitions(
        &self,
    ) -> (
        RestartPartition<'_>,
        HotPartition<'_>,
        CacheBehaviorPartition<'_>,
        &UpdatesConfig,
    ) {
        let Self {
            listen,
            upstreams,
            resolution,
            recursion,
            query_log,
            storage,
            statistics,
            updates,
            query_timeout_ms,
            tcp_io_timeout_ms,
            shutdown_grace_ms,
            max_inflight,
            max_tcp_connections,
            source_limits,
            ecs,
            cache,
            filter,
            filter_subscriptions,
            coalescing,
            metrics,
            dot,
            doh,
            doq,
            web,
            filter_file,
            admin_listen,
        } = self;
        let CacheConfig {
            persistence: cache_persistence,
            enabled: cache_enabled,
            max_entries,
            max_bytes,
            max_variants,
            max_ttl_secs,
            negative_ttl_cap_secs,
            servfail_ttl_secs,
            shards,
            negative_percent,
            prefetch,
            stale,
            ecs_sharing,
            rules,
        } = cache;
        (
            RestartPartition {
                listen,
                upstreams,
                resolution,
                recursion,
                query_timeout_ms,
                tcp_io_timeout_ms,
                shutdown_grace_ms,
                max_inflight,
                max_tcp_connections,
                source_limits,
                ecs,
                coalescing,
                metrics,
                dot,
                doh,
                doq,
                web,
                admin_listen,
            },
            HotPartition {
                query_log,
                storage,
                statistics,
                filter,
                filter_file,
                filter_subscriptions,
                cache_persistence,
            },
            CacheBehaviorPartition {
                cache_enabled,
                max_entries,
                max_bytes,
                max_variants,
                max_ttl_secs,
                negative_ttl_cap_secs,
                servfail_ttl_secs,
                shards,
                negative_percent,
                prefetch,
                stale,
                ecs_sharing,
                rules,
            },
            updates,
        )
    }
}

#[derive(PartialEq, Eq)]
struct RestartPartition<'a> {
    listen: &'a SocketAddr,
    upstreams: &'a crate::upstreams::Settings,
    resolution: &'a ResolutionConfig,
    recursion: &'a crate::recursion::Settings,
    query_timeout_ms: &'a u64,
    tcp_io_timeout_ms: &'a u64,
    shutdown_grace_ms: &'a u64,
    max_inflight: &'a usize,
    max_tcp_connections: &'a usize,
    source_limits: &'a crate::limits::Settings,
    ecs: &'a EcsConfig,
    coalescing: &'a CoalescingConfig,
    metrics: &'a MetricsConfig,
    dot: &'a Option<crate::tls::ListenerConfig>,
    doh: &'a Option<DohConfig>,
    doq: &'a Option<crate::tls::ListenerConfig>,
    web: &'a Option<WebConfig>,
    admin_listen: &'a Option<SocketAddr>,
}

#[derive(PartialEq, Eq)]
struct HotPartition<'a> {
    query_log: &'a crate::query_log::Settings,
    storage: &'a crate::storage::Settings,
    statistics: &'a crate::storage::StatisticsSettings,
    filter: &'a crate::policy::LocalRules,
    filter_file: &'a Option<PathBuf>,
    filter_subscriptions: &'a crate::filter_subscriptions::settings::Settings,
    cache_persistence: &'a CachePersistenceConfig,
}

#[derive(PartialEq, Eq)]
struct CacheBehaviorPartition<'a> {
    cache_enabled: &'a bool,
    max_entries: &'a usize,
    max_bytes: &'a usize,
    max_variants: &'a usize,
    max_ttl_secs: &'a u32,
    negative_ttl_cap_secs: &'a u32,
    servfail_ttl_secs: &'a u32,
    shards: &'a usize,
    negative_percent: &'a u8,
    prefetch: &'a PrefetchConfig,
    stale: &'a StaleConfig,
    ecs_sharing: &'a EcsSharingConfig,
    rules: &'a Vec<CacheRule>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../parins.example.toml");

    #[test]
    fn example_uses_authoritative_cache_and_query_log_defaults() {
        let config = Config::parse(EXAMPLE).unwrap();
        assert_eq!(
            serde_json::to_value(&config.cache).unwrap(),
            serde_json::to_value(CacheConfig::default()).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&config.query_log).unwrap(),
            serde_json::to_value(crate::query_log::Settings::default()).unwrap()
        );
    }

    #[test]
    fn web_public_host_is_one_concrete_normalized_name_or_ip() {
        assert_eq!(
            public_host("BÜCHER.Example").unwrap(),
            "xn--bcher-kva.example"
        );
        assert_eq!(public_host("2001:db8::1").unwrap(), "2001:db8::1");
        for invalid in [
            "",
            "*.example.com",
            "https://dns.example",
            "dns.example:3000",
            "[::1]",
            "dns.example/path",
            "dns.example.",
            "0.0.0.0",
            "a..b",
        ] {
            assert!(public_host(invalid).is_err(), "{invalid}");
        }
        assert!(Config::parse(&format!("{EXAMPLE}\n[web]\npublic_host='dns.example'\n")).is_ok());
        assert!(Config::parse(&format!("{EXAMPLE}\n[web]\npublic_host='*.example'\n")).is_err());
    }

    #[test]
    fn upstreams_is_required_and_removed_fields_are_rejected() {
        let base = "listen='127.0.0.1:5353'\nquery_timeout_ms=1000\ntcp_io_timeout_ms=1000\nshutdown_grace_ms=500\nmax_inflight=128\nmax_tcp_connections=32\n";
        assert!(Config::parse(base).is_err());
        assert!(Config::parse(&format!("{base}upstream='1.1.1.1:53'\n")).is_err());
        let canonical = format!("{base}[upstreams]\nservers=['udp://1.1.1.1:53']\n");
        let config = Config::parse(&canonical).unwrap();
        assert_eq!(config.upstreams.servers, ["udp://1.1.1.1:53"]);
        assert!(crate::upstreams::Pool::new(&config.upstreams, &config).is_ok());
        assert!(Config::parse(&format!("upstream='9.9.9.9:53'\n{canonical}")).is_err());
        assert!(Config::parse(&format!("{base}[upstreams]\nservers=[]\n")).is_err());
        for section in ["upstream_tls", "upstream_pool", "scheduler"] {
            assert!(Config::parse(&format!("{canonical}\n[{section}]\n")).is_err());
        }
    }

    #[test]
    fn source_limits_are_opt_in_and_reject_unknown_or_invalid_settings() {
        assert!(!Config::parse(EXAMPLE).unwrap().source_limits.enabled);
        assert!(
            Config::parse(&format!("{EXAMPLE}\n[source_limits]\nenabled = true\n"))
                .unwrap()
                .source_limits
                .enabled
        );
        for value in [
            "rate_per_sec = 0",
            "burst = 0",
            "max_sources = 65537",
            "ipv4_prefix = 33",
            "ipv6_prefix = 129",
            "max_inflight = 0",
            "max_connections = 0",
            "unknown = 1",
        ] {
            assert!(
                Config::parse(&format!("{EXAMPLE}\n[source_limits]\n{value}\n")).is_err(),
                "{value}"
            );
        }
    }

    #[test]
    fn dot_pool_is_opt_in_and_has_finite_limits() {
        let mut config = Config::parse(EXAMPLE).unwrap();
        assert!(!config.upstreams.dot_pool.enabled);
        config.upstreams.servers = vec!["tls://127.0.0.1:853".into()];
        config.upstreams.dot_pool.enabled = true;
        assert!(config.validate().is_ok());
        for value in [0, 257] {
            config.upstreams.dot_pool.max_connections = value;
            assert!(config.validate().is_err());
        }
        config.upstreams.dot_pool.max_connections = 8;
        for value in [0, 600001] {
            config.upstreams.dot_pool.idle_timeout_ms = value;
            assert!(config.validate().is_err());
        }
        let mut document: toml::Value = toml::from_str(EXAMPLE).unwrap();
        document["upstreams"]["dot_pool"]
            .as_table_mut()
            .unwrap()
            .insert("unknown".into(), toml::Value::Boolean(true));
        let error = Config::parse(&toml::to_string(&document).unwrap()).unwrap_err();
        assert!(format!("{error:#}").contains("unknown field `unknown`"));
    }

    #[test]
    fn every_endpoint_is_checked_for_plain_and_tls_listener_loops() {
        let mut cfg = Config::parse(EXAMPLE).unwrap();
        cfg.upstreams.servers = vec![
            "udp://127.0.0.1:5354".into(),
            format!("udp://{}", cfg.listen),
        ];
        assert!(cfg.validate().is_err());
        cfg.upstreams.servers.pop();
        cfg.listen = "[::]:5354".parse().unwrap();
        assert!(cfg.validate().is_err());
        cfg.upstreams.servers = vec!["tls://127.0.0.1:5354".into()];
        cfg.dot = Some(crate::tls::ListenerConfig {
            listen: "[::ffff:127.0.0.1]:5354".parse().unwrap(),
            files: crate::tls::TlsFiles {
                cert_file: "unused.pem".into(),
                key_file: "unused.key".into(),
            },
        });
        assert!(cfg.validate().is_err());
        cfg.dot.as_mut().unwrap().listen.set_port(8530);
        assert!(cfg.validate().is_ok());
        cfg.upstreams.servers.push("tls://127.0.0.1:8530".into());
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn wildcard_listener_allows_remote_upstream_on_the_same_port() {
        let text = EXAMPLE
            .replace("127.0.0.1:5353", "0.0.0.0:53")
            .replace("127.0.0.1:5354", "192.0.2.53:53");
        Config::parse(&text).unwrap();
        assert!(Config::parse(&text.replace("192.0.2.53:53", "127.0.0.1:53")).is_err());
    }

    #[test]
    fn invalid_config_fails_early() {
        for (from, to) in [
            ("query_timeout_ms = 2000", "query_timeout_ms = 0"),
            ("max_inflight = 256", "max_inflight = 0"),
            ("127.0.0.1:5354", "127.0.0.1:5353"),
            ("127.0.0.1:5354", "0.0.0.0:5354"),
            ("127.0.0.1:5354", "resolver.example:53"),
            ("max_inflight", "max_inflght"),
            ("block_exact = []", "block_exact = ['*.test']"),
            ("block_suffix = []", "block_sufix = []"),
            ("max_groups = 128", "max_groups = 0"),
            ("max_waiters = 64", "max_waiters = 65537"),
            ("interval_secs = 0", "interval_secs = 3601"),
            ("ipv4_prefix = 24", "ipv4_prefix = 33"),
            ("ipv6_prefix = 56", "ipv6_prefix = 129"),
            ("max_entries = 262144", "max_entries = 0"),
            ("max_entries = 262144", "max_entries = 63"),
            ("max_bytes = 268435456", "max_bytes = 511"),
            ("max_variants = 64", "max_variants = 4097"),
            ("max_ttl_secs = 86400", "max_ttl_secs = 0"),
            (
                "negative_ttl_cap_secs = 900",
                "negative_ttl_cap_secs = 604801",
            ),
        ] {
            assert!(
                Config::parse(&EXAMPLE.replacen(from, to, 1)).is_err(),
                "{to}"
            );
        }
    }

    #[test]
    fn cache_policy_validation_and_safe_defaults() {
        let mut cfg = Config::parse(EXAMPLE).unwrap();
        assert!(!cfg.cache.prefetch.enabled && !cfg.cache.stale.enabled);
        cfg.cache.rules.push(CacheRule {
            name: "example.test".into(),
            qtype: Some("A".into()),
            max_ttl_secs: Some(30),
            ..Default::default()
        });
        assert!(cfg.validate().is_ok());
        cfg.cache.rules[0].max_ttl_secs = Some(0);
        assert!(cfg.validate().is_err());
        cfg.cache.rules[0].max_ttl_secs = Some(30);
        cfg.cache.rules[0].qtype = Some("not-a-type".into());
        assert!(cfg.validate().is_err());
        cfg.cache.rules.clear();
        cfg.cache.shards = 0;
        assert!(cfg.validate().is_err());
        cfg.cache.shards = 4;
        cfg.cache.negative_percent = 91;
        assert!(cfg.validate().is_err());
        cfg.cache.negative_percent = 20;
        cfg.cache.prefetch.rate_per_sec = 0;
        assert!(cfg.validate().is_err());
        cfg.cache.prefetch.rate_per_sec = 10;
        cfg.cache.stale.reply_ttl_secs = 0;
        assert!(cfg.validate().is_err());
        cfg.cache.stale.reply_ttl_secs = 30;
        assert!(!cfg.cache.ecs_sharing.enabled);
        for (networks, cooldown, valid) in [
            (2, 60, true),
            (64, 2_592_000, true),
            (1, 3600, false),
            (65, 3600, false),
            (3, 59, false),
            (3, 2_592_001, false),
        ] {
            cfg.cache.ecs_sharing.min_networks = networks;
            cfg.cache.ecs_sharing.revoke_cooldown_secs = cooldown;
            assert_eq!(cfg.validate().is_ok(), valid, "{networks} {cooldown}");
        }
        cfg.cache.ecs_sharing.min_networks = 3;
        cfg.cache.ecs_sharing.revoke_cooldown_secs = 3600;
        let mut largest = cfg.clone();
        largest.cache.max_entries = MAX_CACHE_ENTRIES;
        largest.cache.max_bytes = MAX_CACHE_BYTES;
        largest.cache.persistence.max_bytes = MAX_CACHE_BYTES;
        largest.cache.max_variants = 4096;
        largest.cache.shards = 256;
        largest.cache.max_ttl_secs = MAX_CACHE_TTL_SECS;
        largest.cache.stale.retention_secs = 2_592_000;
        largest.cache.stale.reply_ttl_secs = 3600;
        assert!(largest.validate().is_ok());
        for change in [
            |c: &mut Config| c.cache.max_entries = MAX_CACHE_ENTRIES + 1,
            |c: &mut Config| c.cache.max_bytes = MAX_CACHE_BYTES + 1,
            |c: &mut Config| c.cache.persistence.max_bytes = MAX_CACHE_BYTES + 1,
            |c: &mut Config| c.cache.shards = 257,
            |c: &mut Config| c.cache.max_ttl_secs = MAX_CACHE_TTL_SECS + 1,
            |c: &mut Config| c.cache.stale.reply_ttl_secs = 3601,
        ] {
            let mut config = largest.clone();
            change(&mut config);
            assert!(config.validate().is_err());
        }
        let cache = crate::cache::Cache::new(largest.cache.clone());
        assert_eq!(cache.snapshot()["shards"], 256);
    }
    #[test]
    fn file_preflight_accepts_small_local_budget_and_classifies_active_budget_failure() {
        let text = "listen='127.0.0.1:0'\nquery_timeout_ms=200\ntcp_io_timeout_ms=500\nshutdown_grace_ms=200\nmax_inflight=16\nmax_tcp_connections=8\n[upstreams]\nservers=['127.0.0.1:9']\n[filter]\nenabled=true\nblock_exact=['small.test']\n[filter_subscriptions]\nmax_memory_bytes=1048576\n";
        let root = tempfile::tempdir().unwrap();
        let config = Config::parse(text).unwrap();
        config.check_files().unwrap();
        let policy = config.load_policy().unwrap();
        let material = crate::filter_subscriptions::service::read_only(
            &root.path().join("filter-subscriptions"),
            &config.filter_subscriptions,
            &policy,
        )
        .unwrap();
        assert!(
            material
                .policy
                .blocks(&hickory_proto::rr::Name::from_ascii("small.test").unwrap())
        );
        let active = format!(
            "{text}\n[[filter_subscriptions.sources]]\nid='one'\nname='One'\nurl='https://example.com/one'\nformat='domain_list'\n"
        );
        let error = Config::parse(&active).unwrap().load_policy().unwrap_err();
        assert_eq!(
            crate::filter_subscriptions::service::error_code(&error),
            "subscription_memory_limit"
        );
        assert!(!root.path().join("filter-subscriptions").exists());
    }

    #[test]
    fn classify_change_partitions_all_sections_and_treats_explicit_defaults_as_updates_only() {
        let minimal = "listen = '127.0.0.1:5353'\nquery_timeout_ms = 2000\ntcp_io_timeout_ms = 5000\nshutdown_grace_ms = 3000\nmax_inflight = 256\nmax_tcp_connections = 64\n[upstreams]\nservers = ['udp://127.0.0.1:5354']\n";
        let base = Config::parse(minimal).unwrap();
        let example_with_updates = Config::parse(&format!(
            "# comment\n{}",
            EXAMPLE.replacen(
                "auto_check = true\ncheck_interval_hours = 6",
                "auto_check = false\ncheck_interval_hours = 24",
                1
            )
        ))
        .unwrap();
        for running in [true, false] {
            assert_eq!(
                base.classify_change(&Config::parse(EXAMPLE).unwrap(), running),
                ChangeImpact::UpdatesOnly
            );
            assert_eq!(
                base.classify_change(&example_with_updates, running),
                ChangeImpact::UpdatesOnly
            );
        }

        for section in [
            "[storage]\nflush_interval_ms = 500\n",
            "[query_log]\nenabled = true\n",
            "[statistics]\nretention_secs = 3600\n",
            "[filter]\nenabled = true\nblock_exact = ['blocked.test']\n",
            "filter_file = 'rules.toml'\n",
            "[filter_subscriptions]\nenabled = false\n",
            "[cache.persistence]\nenabled = false\n",
        ] {
            let text = if section.starts_with('[') {
                format!("{minimal}\n{section}")
            } else {
                format!("{section}{minimal}")
            };
            let next = Config::parse(&text).unwrap();
            assert_eq!(
                base.classify_change(&next, true),
                ChangeImpact::Hot {
                    replace_cache: false
                },
                "{section}"
            );
            assert_eq!(
                base.classify_change(&next, false),
                ChangeImpact::Restart,
                "{section}"
            );
        }

        for section in [
            "[cache]\nmax_entries = 1024\n",
            "[cache]\nservfail_ttl_secs = 10\n",
            "[cache.prefetch]\nenabled = true\n",
            "[cache.stale]\nenabled = true\n",
            "[cache.ecs_sharing]\nenabled = true\n",
            "[[cache.rules]]\nname = 'example.test'\nbypass = true\n",
        ] {
            let next = Config::parse(&format!("{minimal}\n{section}")).unwrap();
            assert_eq!(
                base.classify_change(&next, true),
                ChangeImpact::Hot {
                    replace_cache: true
                },
                "{section}"
            );
            assert_eq!(
                base.classify_change(&next, false),
                ChangeImpact::Restart,
                "{section}"
            );
        }

        for mutator in [
            |c: &mut Config| c.listen = "127.0.0.1:5354".parse().unwrap(),
            |c: &mut Config| c.query_timeout_ms += 1,
            |c: &mut Config| c.source_limits.enabled = true,
            |c: &mut Config| c.ecs.enabled = true,
            |c: &mut Config| c.coalescing.enabled = false,
            |c: &mut Config| c.metrics.interval_secs = 15,
            |c: &mut Config| {
                c.web = Some(WebConfig {
                    public_host: "dns.test".into(),
                });
            },
            |c: &mut Config| c.admin_listen = Some("127.0.0.1:9100".parse().unwrap()),
            |c: &mut Config| c.resolution.mode = ResolutionMode::Recursive,
            |c: &mut Config| c.recursion.max_depth = 12,
            |c: &mut Config| c.upstreams.prefer_h3 = true,
        ] {
            let mut next = base.clone();
            mutator(&mut next);
            assert_eq!(base.classify_change(&next, true), ChangeImpact::Restart);
            assert_eq!(base.classify_change(&next, false), ChangeImpact::Restart);
        }
    }
}
