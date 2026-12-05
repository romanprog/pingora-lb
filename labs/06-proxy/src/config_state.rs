use std::fmt;
use std::sync::{Arc, Mutex, TryLockError};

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

/// Payload of a single revision step.
#[derive(Debug)]
pub enum ConfigOp {
    Route(RouteOp),
    Cert(CertOp),
    ReplacePreTlsRules(PreTlsRuleSet),
    /// Matches `UPDATE_TYPE_VERSION_UPDATE_ONLY` / `ACTION_OPERATION_EMPTY`.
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
    /// Another update is currently being applied; incoming write was ignored without blocking.
    UpdateInProgress,
    /// `from_config_version` from MCP does not match our active snapshot version.
    BaseVersionMismatch {
        expected_from: u64,
        actual_current: u64,
    },
    NonMonotonicVersion {
        current: u64,
        incoming: u64,
    },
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
            ApplyErrorKind::UpdateInProgress => write!(
                f,
                "ignoring concurrent config write (target rev {}): another apply is already in progress",
                self.failed_version
            ),
            ApplyErrorKind::BaseVersionMismatch {
                expected_from,
                actual_current,
            } => write!(
                f,
                "delta base version mismatch (target rev {}): server built delta from {expected_from}, but proxy is at {actual_current}",
                self.failed_version
            ),
            ApplyErrorKind::NonMonotonicVersion { current, incoming } => write!(
                f,
                "version regression at rev {incoming} (current is {current})"
            ),
            ApplyErrorKind::Route(e) => {
                write!(f, "route error at rev {}: {e}", self.failed_version)
            }
            ApplyErrorKind::Cert(e) => {
                write!(f, "cert error at rev {}: {e}", self.failed_version)
            }
        }
    }
}

impl std::error::Error for ApplyError {}

/// Single atomic state holder for the entire proxy process.
pub struct ConfigManager {
    active: ArcSwap<ConfigSnapshot>,
    /// Non-blocking guard (`try_lock` only!): rejects concurrent writes immediately while an update is in flight.
    applying: Mutex<()>,
}

impl ConfigManager {
    pub fn new(initial: ConfigSnapshot) -> Self {
        Self {
            active: ArcSwap::from_pointee(initial),
            applying: Mutex::new(()),
        }
    }

    /// Lock-free load of the current consistent snapshot (`O(1)`, zero heap allocations).
    #[inline]
    pub fn load(&self) -> Guard<Arc<ConfigSnapshot>> {
        self.active.load()
    }

    /// Returns `true` if a background update is currently running (handy later to pause `Ping`!).
    #[inline]
    pub fn is_applying(&self) -> bool {
        self.applying.try_lock().is_err()
    }

    fn try_acquire_apply_slot(
        &self,
        target_version: u64,
    ) -> Result<std::sync::MutexGuard<'_, ()>, ApplyError> {
        match self.applying.try_lock() {
            Ok(guard) => Ok(guard),
            Err(TryLockError::Poisoned(poisoned)) => Ok(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => {
                let err = ApplyError {
                    failed_version: target_version,
                    kind: ApplyErrorKind::UpdateInProgress,
                };
                eprintln!("[WARN config] {err}");
                Err(err)
            }
        }
    }

    /// Atomically replaces the entire world (`UPDATE_TYPE_SNAPSHOT`).
    /// Immediately ignores and logs if another apply is already in progress.
    pub fn replace_snapshot(&self, snapshot: ConfigSnapshot) -> Result<u64, ApplyError> {
        let _slot = self.try_acquire_apply_slot(snapshot.version)?;
        let ver = snapshot.version;
        self.active.store(Arc::new(snapshot));
        Ok(ver)
    }

    /// Transactional all-or-nothing delta apply (`UPDATE_TYPE_DELTA`).
    /// - If another apply is running -> immediately returns `Err(UpdateInProgress)` and logs a warning.
    /// - If `expected_from` is `Some(v)` and `v != active.version` -> rejects stale/out-of-order delta.
    /// - If any step fails validation -> active snapshot stays untouched at its prior version.
    pub fn apply_delta_batch(
        &self,
        expected_from: Option<u64>,
        ops: impl IntoIterator<Item = VersionedOp>,
    ) -> Result<u64, ApplyError> {
        let _slot = self.try_acquire_apply_slot(expected_from.unwrap_or(0))?;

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

        let mut routes_dirty = false;
        let mut certs_dirty = false;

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
                        .stage_upsert(shop)
                        .map_err(|e| ApplyError {
                            failed_version: step.version,
                            kind: ApplyErrorKind::Route(e),
                        })?;
                    routes_dirty = true;
                }
                ConfigOp::Route(RouteOp::Remove(shop_id)) => {
                    Arc::make_mut(&mut next.routes).stage_remove(shop_id);
                    routes_dirty = true;
                }
                ConfigOp::Cert(CertOp::Upsert(entry)) => {
                    Arc::make_mut(&mut next.certs)
                        .stage_upsert(entry)
                        .map_err(|e| ApplyError {
                            failed_version: step.version,
                            kind: ApplyErrorKind::Cert(e),
                        })?;
                    certs_dirty = true;
                }
                ConfigOp::Cert(CertOp::Remove(cert_id)) => {
                    Arc::make_mut(&mut next.certs).stage_remove(cert_id);
                    certs_dirty = true;
                }
                ConfigOp::ReplacePreTlsRules(rules) => {
                    next.pre_tls = Arc::new(rules);
                }
                ConfigOp::VersionUpdateOnly => {}
            }

            next.version = step.version;
        }

        // Finalize & validate derived flat indexes ONCE per batch!
        if routes_dirty {
            Arc::make_mut(&mut next.routes)
                .rebuild_and_validate()
                .map_err(|e| ApplyError {
                    failed_version: next.version,
                    kind: ApplyErrorKind::Route(e),
                })?;
        }

        if certs_dirty {
            Arc::make_mut(&mut next.certs)
                .rebuild_and_validate()
                .map_err(|e| ApplyError {
                    failed_version: next.version,
                    kind: ApplyErrorKind::Cert(e),
                })?;
        }

        let committed_version = next.version;
        self.active.store(Arc::new(next));
        Ok(committed_version)
    }
}
