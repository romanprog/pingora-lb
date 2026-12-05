use std::fmt;
use std::sync::Arc;

use arc_swap::{ArcSwap, Guard};

use crate::cert_store::{CertError, CertOp, CertTable};
use crate::pre_tls_filter::PreTlsRuleSet;
use crate::router::{RouteError, RouteOp, RoutingTable};

/// Immutable, mutually consistent world snapshot tied to a single control-plane revision.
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

/// Payload of a single revision step received from MCP.
#[derive(Debug)]
pub enum ConfigOp {
    Route(RouteOp),
    Cert(CertOp),
    ReplacePreTlsRules(PreTlsRuleSet),
    /// Keeps node revision in sync when control-plane changes do not affect this dataplane.
    VersionUpdateOnly,
}

/// Monotonically versioned delta operation.
#[derive(Debug)]
pub struct VersionedOp {
    pub version: u64,
    pub op: ConfigOp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyErrorKind {
    NonMonotonicVersion { current: u64, incoming: u64 },
    Route(RouteError),
    Cert(CertError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyError {
    pub failed_version: u64,
    pub kind: ApplyErrorKind,
}

impl fmt::Display for ApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ApplyErrorKind::NonMonotonicVersion { current, incoming } => write!(
                f,
                "version regression at rev {incoming} (current is {current})"
            ),
            ApplyErrorKind::Route(e) => {
                write!(f, "route error at rev {}: {e}", self.failed_version)
            }
            ApplyErrorKind::Cert(e) => write!(f, "cert error at rev {}: {e}", self.failed_version),
        }
    }
}

impl std::error::Error for ApplyError {}

/// Single atomic state holder for the entire proxy process.
pub struct ConfigManager {
    active: ArcSwap<ConfigSnapshot>,
}

impl ConfigManager {
    pub fn new(initial: ConfigSnapshot) -> Self {
        Self {
            active: ArcSwap::from_pointee(initial),
        }
    }

    /// Lock-free load of the current consistent snapshot (`O(1)`, zero heap allocations).
    #[inline]
    pub fn load(&self) -> Guard<Arc<ConfigSnapshot>> {
        self.active.load()
    }

    /// Atomically replaces the entire world from a full MCP / DR disk snapshot.
    pub fn replace_snapshot(&self, snapshot: ConfigSnapshot) {
        self.active.store(Arc::new(snapshot));
    }

    /// Transactional all-or-nothing batch apply.
    /// If ANY operation fails validation, the active snapshot remains untouched at its prior version.
    pub fn apply_delta_batch(
        &self,
        ops: impl IntoIterator<Item = VersionedOp>,
    ) -> Result<u64, ApplyError> {
        // Clone only the 3 `Arc` pointers + u64 (~32 bytes on stack).
        let mut next: ConfigSnapshot = (**self.active.load()).clone();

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
