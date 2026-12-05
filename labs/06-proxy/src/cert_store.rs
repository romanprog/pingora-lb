use std::fmt;
use std::sync::Arc;

use imbl::HashMap as ImHashMap;
use rustls::crypto::ring::default_provider;
use rustls::sign::CertifiedKey;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::HashMap as StdHashMap;
use uuid::Uuid;

use crate::router::Domain;

/// Domain entry inside a certificate: either `shop.com` or `*.shop.com`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CertPattern {
    Exact(Domain),
    /// Stores the base zone without the leading `*.` (e.g. `horoshop.ua` for `*.horoshop.ua`).
    Wildcard(Domain),
}

impl CertPattern {
    pub fn parse(raw: &str) -> Option<Self> {
        if let Some(base) = raw.strip_prefix("*.") {
            // Reject `*.*.domain.com` or empty labels; `Domain::parse` requires at least one dot in `base`!
            Domain::parse(base).map(Self::Wildcard)
        } else {
            Domain::parse(raw).map(Self::Exact)
        }
    }
}

impl fmt::Display for CertPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(d) => write!(f, "{d}"),
            Self::Wildcard(base) => write!(f, "*.{base}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertError {
    InvalidDomain {
        cert_uuid: Uuid,
        domain: Arc<str>,
    },
    EmptyDomainList {
        cert_uuid: Uuid,
    },
    InvalidPemOrKey {
        cert_uuid: Uuid,
        reason: Arc<str>,
    },
    DomainsConflict {
        existing_cert: Uuid,
        cert_uuid: Uuid,
        pattern: CertPattern,
    },
}

impl fmt::Display for CertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDomain { cert_uuid, domain } => {
                write!(
                    f,
                    "Certificate {cert_uuid} has invalid domain pattern: {domain}"
                )
            }
            Self::EmptyDomainList { cert_uuid } => {
                write!(f, "Certificate {cert_uuid} has empty domain list")
            }
            Self::InvalidPemOrKey { cert_uuid, reason } => {
                write!(
                    f,
                    "Certificate {cert_uuid} failed PEM/key validation: {reason}"
                )
            }
            Self::DomainsConflict {
                existing_cert,
                cert_uuid,
                pattern,
            } => write!(
                f,
                "Certificate {cert_uuid} pattern {pattern} conflicts with existing certificate {existing_cert}"
            ),
        }
    }
}

impl std::error::Error for CertError {}

/// Parsed, ready-to-serve TLS certificate + domain patterns for L7 `Host` verification.
#[derive(Debug)]
pub struct CertEntry {
    pub uuid: Uuid,
    pub certified_key: Arc<CertifiedKey>,
    pub patterns: Vec<CertPattern>,
}

impl CertEntry {
    /// Parses `fullchain_pem` + `privkey_pem` and validates all domain patterns up front.
    pub fn try_new<'a>(
        uuid: Uuid,
        fullchain_pem: &[u8],
        privkey_pem: &[u8],
        raw_domains: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, CertError> {
        let mut patterns = Vec::new();
        for raw in raw_domains {
            let pat = CertPattern::parse(raw).ok_or_else(|| CertError::InvalidDomain {
                cert_uuid: uuid,
                domain: Arc::from(raw),
            })?;
            if !patterns.contains(&pat) {
                patterns.push(pat);
            }
        }

        if patterns.is_empty() {
            return Err(CertError::EmptyDomainList { cert_uuid: uuid });
        }

        let cert_chain: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(fullchain_pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| CertError::InvalidPemOrKey {
                    cert_uuid: uuid,
                    reason: Arc::from(format!("invalid cert PEM: {e}")),
                })?;

        if cert_chain.is_empty() {
            return Err(CertError::InvalidPemOrKey {
                cert_uuid: uuid,
                reason: Arc::from("certificate PEM contains no CERTIFICATE blocks"),
            });
        }

        let private_key =
            PrivateKeyDer::from_pem_slice(privkey_pem).map_err(|e| CertError::InvalidPemOrKey {
                cert_uuid: uuid,
                reason: Arc::from(format!("invalid private key PEM: {e}")),
            })?;

        let certified_key = CertifiedKey::from_der(cert_chain, private_key, &default_provider())
            .map_err(|e| CertError::InvalidPemOrKey {
                cert_uuid: uuid,
                reason: Arc::from(format!("key/cert mismatch or unsupported key: {e}")),
            })?;

        Ok(Self {
            uuid,
            certified_key: Arc::new(certified_key),
            patterns,
        })
    }

    /// Checks whether this certificate covers an HTTP `Host` header (RFC 6125 single-label wildcard rules).
    pub fn covers_host(&self, host: &str) -> bool {
        let wildcard_parent = split_wildcard_parent(host);

        for pat in &self.patterns {
            match pat {
                CertPattern::Exact(d) if d.as_str().eq_ignore_ascii_case(host) => return true,
                CertPattern::Wildcard(base) => {
                    if let Some(parent) = wildcard_parent
                        && base.as_str().eq_ignore_ascii_case(parent)
                    {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }
}

#[derive(Debug)]
pub enum CertOp {
    Upsert(CertEntry),
    Remove(Uuid),
}

/// Certificate store: `by_id` is the persistent source of truth; `by_exact` and `by_wildcard` are flat O(1) lookup indexes.
#[derive(Debug, Default, Clone)]
pub struct CertTable {
    by_id: ImHashMap<Uuid, Arc<CertEntry>>,
    by_exact: Arc<StdHashMap<Domain, Arc<CertEntry>>>,
    by_wildcard: Arc<StdHashMap<Domain, Arc<CertEntry>>>,
}

impl CertTable {
    pub fn find_by_id(&self, cert_id: &Uuid) -> Option<Arc<CertEntry>> {
        self.by_id.get(cert_id).cloned()
    }

    /// Resolves a certificate for `host` with exact-match priority over `*.parent` wildcard.
    pub fn find_by_host(&self, host: &str) -> Option<Arc<CertEntry>> {
        if host.bytes().all(|b| !b.is_ascii_uppercase()) {
            return self.lookup_lowercase(host);
        }
        let lower = host.to_ascii_lowercase();
        self.lookup_lowercase(&lower)
    }

    fn lookup_lowercase(&self, lower_host: &str) -> Option<Arc<CertEntry>> {
        // 1. Exact match always wins (e.g. `promo.shop.com` beats `*.shop.com`)
        if let Some(exact) = self.by_exact.get(lower_host) {
            return Some(Arc::clone(exact));
        }

        // 2. Single-level wildcard fallback (`sub.horoshop.ua` -> lookup `horoshop.ua` in `by_wildcard`)
        let parent = split_wildcard_parent(lower_host)?;
        self.by_wildcard.get(parent).cloned()
    }

    pub fn stage_upsert(&mut self, entry: CertEntry) -> Result<(), CertError> {
        if entry.patterns.is_empty() {
            return Err(CertError::EmptyDomainList {
                cert_uuid: entry.uuid,
            });
        }
        self.by_id.insert(entry.uuid, Arc::new(entry));
        Ok(())
    }

    pub fn stage_remove(&mut self, cert_id: Uuid) {
        self.by_id.remove(&cert_id);
    }

    pub fn rebuild_and_validate(&mut self) -> Result<(), CertError> {
        let mut exact_index = StdHashMap::with_capacity(self.by_id.len() * 2);
        let mut wildcard_index = StdHashMap::new();

        for entry in self.by_id.values() {
            for pat in &entry.patterns {
                match pat {
                    CertPattern::Exact(d) => {
                        if let Some(existing) = exact_index.insert(d.clone(), Arc::clone(entry))
                            && existing.uuid != entry.uuid
                        {
                            return Err(CertError::DomainsConflict {
                                existing_cert: existing.uuid,
                                cert_uuid: entry.uuid,
                                pattern: pat.clone(),
                            });
                        }
                    }
                    CertPattern::Wildcard(base) => {
                        if let Some(existing) =
                            wildcard_index.insert(base.clone(), Arc::clone(entry))
                            && existing.uuid != entry.uuid
                        {
                            return Err(CertError::DomainsConflict {
                                existing_cert: existing.uuid,
                                cert_uuid: entry.uuid,
                                pattern: pat.clone(),
                            });
                        }
                    }
                }
            }
        }

        self.by_exact = Arc::new(exact_index);
        self.by_wildcard = Arc::new(wildcard_index);
        Ok(())
    }
}
/// Extracts `parent.tld` from `label.parent.tld` for RFC 6125 wildcard matching.
/// Ensures `label` is non-empty and `parent` still contains at least one dot (never matches `*.com`).
fn split_wildcard_parent(host: &str) -> Option<&str> {
    let (first_label, parent) = host.split_once('.')?;
    if first_label.is_empty() || !parent.contains('.') {
        return None;
    }
    Some(parent)
}
