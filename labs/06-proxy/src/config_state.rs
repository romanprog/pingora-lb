use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use arc_swap::{ArcSwap, Guard};
use bytes::Bytes;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use thiserror::Error;

use crate::cert_store::{CertError, CertOp, CertTable};
use crate::filters::acme_route::AcmeTechRouteFilter;
use crate::filters::blacklist::L7BlacklistFilter;
use crate::filters::denied_paths::DeniedPathsFilter;
use crate::filters::pre_tls::{PreTlsBlacklistFilter, PreTlsIpFlagsFilter, PreTlsRulesFilter};
use crate::filters::real_ip::RealIpFilter;
use crate::filters::shop::LongRunningMatch;
use crate::ip_set::IpSet;
use crate::pipeline::{L7Pipeline, PreTlsPipeline};
use crate::pre_tls_filter::PreTlsRuleSet;
use crate::response_cache::ResponseCache;
use crate::router::{RouteError, RouteOp, RoutingTable};

const DEFAULT_BLOCKED_HTML: &[u8] =
    b"<!doctype html><html><body><h1>429 Store Temporarily Blocked</h1></body></html>\n";
const DEFAULT_MAINTENANCE_HTML: &[u8] =
    b"<!doctype html><html><body><h1>503 Store Under Maintenance</h1></body></html>\n";
const DEFAULT_DENIED_PREFIX: &str = "/horoshop_services/";

#[derive(Debug, Clone)]
pub struct ConfigSnapshot {
    pub version: u64,
    pub routes: Arc<RoutingTable>,
    pub certs: Arc<CertTable>,

    // Unified immutable IP lists & global rules from MCP
    pub cloudflare_ips: Arc<IpSet>,
    pub ip_whitelist: Arc<IpSet>,
    pub ip_blacklist: Arc<IpSet>,
    pub denied_prefixes: Arc<[Arc<str>]>,
    pub long_running_routes: Arc<[LongRunningMatch]>,
    pub pre_tls_rules: Arc<PreTlsRuleSet>,
    pub blocked_html: Bytes,
    pub maintenance_html: Bytes,

    // Shared stateful short-TTL in-memory micro-cache (carried over across config updates!)
    pub response_cache: Arc<ResponseCache>,

    // Compiled global execution pipelines (rebuilt only when global inputs change)
    pub pre_tls: Arc<PreTlsPipeline>,
    /// Runs BEFORE shop lookup (`RealIpFilter` -> `DeniedPathsFilter` -> `AcmeTechRouteFilter`).
    pub pre_shop_l7: Arc<L7Pipeline>,
    /// Runs AFTER shop lookup & `421` check (`L7BlacklistFilter`, plus future GeoIP/RateLimits/Captcha).
    pub global_l7: Arc<L7Pipeline>,
}

impl Default for ConfigSnapshot {
    fn default() -> Self {
        let mut snap = Self {
            version: 0,
            routes: Arc::new(RoutingTable::default()),
            certs: Arc::new(CertTable::default()),
            cloudflare_ips: Arc::new(IpSet::default()),
            ip_whitelist: Arc::new(IpSet::default()),
            ip_blacklist: Arc::new(IpSet::default()),
            denied_prefixes: Arc::from([Arc::from(DEFAULT_DENIED_PREFIX)]),
            long_running_routes: Arc::from([LongRunningMatch::Prefix(Arc::from(
                "/priceListImport/",
            ))]),
            pre_tls_rules: Arc::new(PreTlsRuleSet::default()),
            blocked_html: Bytes::from_static(DEFAULT_BLOCKED_HTML),
            maintenance_html: Bytes::from_static(DEFAULT_MAINTENANCE_HTML),
            response_cache: Arc::new(ResponseCache::default()),
            pre_tls: Arc::new(PreTlsPipeline::default()),
            pre_shop_l7: Arc::new(L7Pipeline::default()),
            global_l7: Arc::new(L7Pipeline::default()),
        };
        snap.pre_tls = Arc::new(snap.compile_pre_tls());
        snap.pre_shop_l7 = Arc::new(snap.compile_pre_shop_l7());
        snap.global_l7 = Arc::new(snap.compile_global_l7());
        snap
    }
}

impl ConfigSnapshot {
    pub fn compile_pre_tls(&self) -> PreTlsPipeline {
        let mut builder = PreTlsPipeline::builder();
        builder.push(PreTlsIpFlagsFilter::new(
            Arc::clone(&self.cloudflare_ips),
            Arc::clone(&self.ip_whitelist),
        ));
        if !self.ip_blacklist.is_empty() {
            builder.push(PreTlsBlacklistFilter::new(Arc::clone(&self.ip_blacklist)));
        }
        if !self.pre_tls_rules.is_empty() {
            builder.push(PreTlsRulesFilter::new(Arc::clone(&self.pre_tls_rules)));
        }
        builder.build()
    }

    pub fn compile_pre_shop_l7(&self) -> L7Pipeline {
        let mut builder = L7Pipeline::builder();
        builder.push(RealIpFilter::new(Arc::clone(&self.ip_whitelist)));

        let denied = DeniedPathsFilter::new(self.denied_prefixes.iter().map(AsRef::as_ref));
        if !denied.is_empty() {
            builder.push(denied);
        }

        builder.push(AcmeTechRouteFilter);
        builder.build()
    }

    pub fn compile_global_l7(&self) -> L7Pipeline {
        let mut builder = L7Pipeline::builder();
        if !self.ip_blacklist.is_empty() {
            builder.push(L7BlacklistFilter::new(Arc::clone(&self.ip_blacklist)));
        }
        builder.build()
    }
}

#[derive(Debug)]
pub enum ConfigOp {
    Route(RouteOp),
    Cert(CertOp),
    ReplaceCloudflareIps(IpSet),
    ReplaceIpWhitelist(IpSet),
    ReplaceIpBlacklist(IpSet),
    ReplaceDeniedPrefixes(Vec<Arc<str>>),
    ReplacePreTlsRules(PreTlsRuleSet),
    VersionUpdateOnly,
}

#[derive(Debug)]
pub struct VersionedOp {
    pub version: u64,
    pub op: ConfigOp,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ApplyErrorKind {
    #[error("server built delta from {expected_from}, but proxy is at {actual_current}")]
    BaseVersionMismatch {
        expected_from: u64,
        actual_current: u64,
    },

    #[error("version regression at rev {incoming} (current is {current})")]
    NonMonotonicVersion { current: u64, incoming: u64 },

    #[error("route error: {0}")]
    Route(#[from] RouteError),

    #[error("cert error: {0}")]
    Cert(#[from] CertError),
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("config apply failed at rev {failed_version}: {kind}")]
pub struct ApplyError {
    pub failed_version: u64,
    #[source]
    pub kind: ApplyErrorKind,
}

pub struct ConfigManager {
    active: ArcSwap<ConfigSnapshot>,
    applying: AtomicBool,
}

/// Resets `applying` flag back to `false` on any scope exit (early `Err` return or panic).
struct ApplyGuard<'a>(&'a AtomicBool);

impl Drop for ApplyGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl fmt::Debug for ConfigManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigManager")
            .field("version", &self.active.load().version)
            .finish()
    }
}

impl ResolvesServerCert for ConfigManager {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name()?;
        let snap = self.active.load();
        let cert = snap.certs.find_by_host(sni)?;
        Some(Arc::clone(&cert.certified_key))
    }
}

impl ConfigManager {
    pub fn new(initial: ConfigSnapshot) -> Self {
        Self {
            active: ArcSwap::from_pointee(initial),
            applying: AtomicBool::new(false),
        }
    }

    #[inline]
    pub fn load(&self) -> Guard<Arc<ConfigSnapshot>> {
        self.active.load()
    }

    #[inline]
    pub fn is_applying(&self) -> bool {
        self.applying.load(Ordering::Acquire)
    }

    fn try_begin_apply(&self) -> Option<ApplyGuard<'_>> {
        if self
            .applying
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            let cur = self.active.load().version;
            eprintln!(
                "[WARN config] ignoring concurrent update: apply already in progress (active rev {cur})"
            );
            return None;
        }
        Some(ApplyGuard(&self.applying))
    }

    pub fn replace_snapshot(&self, mut snapshot: ConfigSnapshot) -> Result<u64, ApplyError> {
        let Some(_guard) = self.try_begin_apply() else {
            return Ok(self.active.load().version);
        };

        // Preserve active in-memory response cache across full snapshots.
        snapshot.response_cache = Arc::clone(&self.active.load().response_cache);
        snapshot.pre_tls = Arc::new(snapshot.compile_pre_tls());
        snapshot.pre_shop_l7 = Arc::new(snapshot.compile_pre_shop_l7());
        snapshot.global_l7 = Arc::new(snapshot.compile_global_l7());

        let ver = snapshot.version;
        self.active.store(Arc::new(snapshot));
        Ok(ver)
    }

    // TODO(protocol-v2): Introduce explicit `APPLYING` / `BUSY` ACK status or sequential apply queue
    // so MCP does not re-push heavy initial snapshots if MCP reconnects while `active.version == 0`.
    pub fn apply_delta_batch(
        &self,
        expected_from: Option<u64>,
        ops: impl IntoIterator<Item = VersionedOp>,
    ) -> Result<u64, ApplyError> {
        let Some(_guard) = self.try_begin_apply() else {
            return Ok(self.active.load().version);
        };

        let mut next: ConfigSnapshot = (**self.active.load()).clone();

        if let Some(from_ver) = expected_from
            && next.version != from_ver
        {
            let err = ApplyError {
                failed_version: from_ver,
                kind: ApplyErrorKind::BaseVersionMismatch {
                    expected_from: from_ver,
                    actual_current: next.version,
                },
            };
            eprintln!("[WARN config] {err}");
            return Err(err);
        }

        let mut rebuild_pre_tls = false;
        let mut rebuild_pre_shop_l7 = false;
        let mut rebuild_global_l7 = false;

        for step in ops {
            if step.version <= next.version {
                return Err(ApplyError {
                    failed_version: step.version,
                    kind: ApplyErrorKind::NonMonotonicVersion {
                        current: next.version,
                        incoming: step.version,
                    },
                });
            }

            match step.op {
                ConfigOp::Route(RouteOp::Upsert(spec)) => {
                    let compiled_shop = spec.compile(
                        &next.blocked_html,
                        &next.maintenance_html,
                        &next.long_running_routes,
                        &next.response_cache,
                    );
                    Arc::make_mut(&mut next.routes)
                        .upsert(compiled_shop)
                        .map_err(|e| ApplyError {
                            failed_version: step.version,
                            kind: ApplyErrorKind::Route(e),
                        })?;
                }
                ConfigOp::Route(RouteOp::Remove(shop_id)) => {
                    Arc::make_mut(&mut next.routes).remove(shop_id);
                }
                ConfigOp::Cert(CertOp::Upsert(entry)) => {
                    Arc::make_mut(&mut next.certs)
                        .upsert(entry)
                        .map_err(|e| ApplyError {
                            failed_version: step.version,
                            kind: ApplyErrorKind::Cert(e),
                        })?;
                }
                ConfigOp::Cert(CertOp::Remove(cert_id)) => {
                    Arc::make_mut(&mut next.certs).remove(cert_id);
                }
                ConfigOp::ReplaceCloudflareIps(ips) => {
                    next.cloudflare_ips = Arc::new(ips);
                    rebuild_pre_tls = true;
                }
                ConfigOp::ReplaceIpWhitelist(ips) => {
                    next.ip_whitelist = Arc::new(ips);
                    rebuild_pre_tls = true;
                    rebuild_pre_shop_l7 = true;
                }
                ConfigOp::ReplaceIpBlacklist(ips) => {
                    next.ip_blacklist = Arc::new(ips);
                    rebuild_pre_tls = true;
                    rebuild_global_l7 = true;
                }
                ConfigOp::ReplaceDeniedPrefixes(prefixes) => {
                    next.denied_prefixes = Arc::from(prefixes);
                    rebuild_pre_shop_l7 = true;
                }
                ConfigOp::ReplacePreTlsRules(rules) => {
                    next.pre_tls_rules = Arc::new(rules);
                    rebuild_pre_tls = true;
                }
                ConfigOp::VersionUpdateOnly => {}
            }

            next.version = step.version;
        }

        if rebuild_pre_tls {
            next.pre_tls = Arc::new(next.compile_pre_tls());
        }
        if rebuild_pre_shop_l7 {
            next.pre_shop_l7 = Arc::new(next.compile_pre_shop_l7());
        }
        if rebuild_global_l7 {
            next.global_l7 = Arc::new(next.compile_global_l7());
        }

        let committed_version = next.version;
        self.active.store(Arc::new(next));
        Ok(committed_version)
    }
}
