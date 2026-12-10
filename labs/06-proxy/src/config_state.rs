use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use arc_swap::{ArcSwap, Guard};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use thiserror::Error;

use crate::cert_store::{CertError, CertOp, CertTable};
use crate::pre_tls_filter::PreTlsRuleSet;
use crate::router::{RouteError, RouteOp, RoutingTable};

#[derive(Debug, Clone)]
pub struct ConfigSnapshot {
    pub version: u64,
    pub routes: Arc<RoutingTable>,
    pub certs: Arc<CertTable>,
    pub pre_tls: Arc<PreTlsRuleSet>,
}

impl Default for ConfigSnapshot {
    fn default() -> Self {
        Self {
            version: 0,
            routes: Arc::new(RoutingTable::default()),
            certs: Arc::new(CertTable::default()),
            pre_tls: Arc::new(PreTlsRuleSet::default()),
        }
    }
}

#[derive(Debug)]
pub enum ConfigOp {
    Route(RouteOp),
    Cert(CertOp),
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

    pub fn replace_snapshot(&self, snapshot: ConfigSnapshot) -> Result<u64, ApplyError> {
        let Some(_guard) = self.try_begin_apply() else {
            return Ok(self.active.load().version);
        };

        let ver = snapshot.version;
        self.active.store(Arc::new(snapshot));
        Ok(ver)
    }
    // TODO(protocol-v2): Handle MCP restart during a long-running initial snapshot apply.
    // If `hproxy` is busy applying a heavy initial snapshot (`active.version == 0`) and MCP restarts
    // mid-flight, the reconnected MCP will push another snapshot. Dropping the concurrent write and
    // immediately returning `Ok(0)` causes MCP to see `version == 0` and re-push snapshots until
    // protocol backoff kicks in (up to 24s) or the in-flight apply finishes. Returning `Err` would
    // trigger the exact same snapshot retries while also incrementing MCP error counters.
    // Fix in protocol v2: introduce an explicit `APPLYING` / `BUSY` ACK status so MCP waits without
    // retrying, or serialize stream reads/ACKs behind a single sequential apply queue.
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
                ConfigOp::Route(RouteOp::Upsert(shop)) => {
                    Arc::make_mut(&mut next.routes)
                        .upsert(shop)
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
                ConfigOp::ReplacePreTlsRules(rules) => {
                    next.pre_tls = Arc::new(rules);
                }
                ConfigOp::VersionUpdateOnly => {}
            }

            next.version = step.version;
        }

        let committed_version = next.version;
        self.active.store(Arc::new(next));
        Ok(committed_version)
    }
}
