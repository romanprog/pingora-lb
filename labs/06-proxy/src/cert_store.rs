use std::fmt;
use std::sync::Arc;

use imbl::HashMap;
use rustls::crypto::ring::default_provider;
use rustls::sign::CertifiedKey;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use thiserror::Error;
use uuid::Uuid;

use crate::router::Domain;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CertPattern {
    Exact(Domain),
    /// Stores the base zone without the leading `*.` (e.g. `horoshop.ua` for `*.horoshop.ua`).
    Wildcard(Domain),
}

impl CertPattern {
    pub fn parse(raw: &str) -> Option<Self> {
        if let Some(base) = raw.strip_prefix("*.") {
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

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CertError {
    #[error("Certificate {cert_uuid} has invalid domain pattern: {domain}")]
    InvalidDomain { cert_uuid: Uuid, domain: String },

    #[error("Certificate {cert_uuid} has empty domain list")]
    EmptyDomainList { cert_uuid: Uuid },

    #[error("Certificate {cert_uuid} failed PEM/key validation: {reason}")]
    InvalidPemOrKey { cert_uuid: Uuid, reason: String },

    #[error(
        "Certificate {cert_uuid} pattern {pattern} conflicts with existing certificate {existing_cert}"
    )]
    DomainsConflict {
        existing_cert: Uuid,
        cert_uuid: Uuid,
        pattern: CertPattern,
    },
}

#[derive(Debug)]
pub struct CertEntry {
    pub uuid: Uuid,
    pub certified_key: Arc<CertifiedKey>,
    pub patterns: Vec<CertPattern>,
}

impl CertEntry {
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
                domain: raw.to_owned(),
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
                    reason: format!("invalid cert PEM: {e}"),
                })?;

        if cert_chain.is_empty() {
            return Err(CertError::InvalidPemOrKey {
                cert_uuid: uuid,
                reason: "certificate PEM contains no CERTIFICATE blocks".to_owned(),
            });
        }

        let private_key =
            PrivateKeyDer::from_pem_slice(privkey_pem).map_err(|e| CertError::InvalidPemOrKey {
                cert_uuid: uuid,
                reason: format!("invalid private key PEM: {e}"),
            })?;

        let certified_key = CertifiedKey::from_der(cert_chain, private_key, &default_provider())
            .map_err(|e| CertError::InvalidPemOrKey {
                cert_uuid: uuid,
                reason: format!("key/cert mismatch or unsupported key: {e}"),
            })?;

        Ok(Self {
            uuid,
            certified_key: Arc::new(certified_key),
            patterns,
        })
    }
}

#[derive(Debug)]
pub enum CertOp {
    Upsert(CertEntry),
    Remove(Uuid),
}

#[derive(Debug, Default, Clone)]
pub struct CertTable {
    by_exact: HashMap<Domain, Arc<CertEntry>>,
    by_wildcard: HashMap<Domain, Arc<CertEntry>>,
    by_id: HashMap<Uuid, Arc<CertEntry>>,
}

impl CertTable {
    pub fn find_by_id(&self, cert_id: &Uuid) -> Option<Arc<CertEntry>> {
        self.by_id.get(cert_id).cloned()
    }

    pub fn find_by_host(&self, host: &str) -> Option<Arc<CertEntry>> {
        if host.bytes().all(|b| !b.is_ascii_uppercase()) {
            return self.lookup_lowercase(host);
        }
        let lower = host.to_ascii_lowercase();
        self.lookup_lowercase(&lower)
    }

    fn lookup_lowercase(&self, lower_host: &str) -> Option<Arc<CertEntry>> {
        if let Some(exact) = self.by_exact.get(lower_host) {
            return Some(Arc::clone(exact));
        }

        let parent = split_wildcard_parent(lower_host)?;
        self.by_wildcard.get(parent).cloned()
    }

    pub fn upsert(&mut self, entry: CertEntry) -> Result<(), CertError> {
        if entry.patterns.is_empty() {
            return Err(CertError::EmptyDomainList {
                cert_uuid: entry.uuid,
            });
        }

        for pat in &entry.patterns {
            let existing = match pat {
                CertPattern::Exact(d) => self.by_exact.get(d),
                CertPattern::Wildcard(base) => self.by_wildcard.get(base),
            };
            if let Some(found) = existing
                && found.uuid != entry.uuid
            {
                return Err(CertError::DomainsConflict {
                    existing_cert: found.uuid,
                    cert_uuid: entry.uuid,
                    pattern: pat.clone(),
                });
            }
        }

        self.remove(entry.uuid);
        let entry = Arc::new(entry);
        for pat in &entry.patterns {
            match pat {
                CertPattern::Exact(d) => {
                    self.by_exact.insert(d.clone(), Arc::clone(&entry));
                }
                CertPattern::Wildcard(base) => {
                    self.by_wildcard.insert(base.clone(), Arc::clone(&entry));
                }
            }
        }
        self.by_id.insert(entry.uuid, entry);
        Ok(())
    }

    pub fn remove(&mut self, cert_id: Uuid) {
        if let Some(old) = self.by_id.remove(&cert_id) {
            for pat in &old.patterns {
                match pat {
                    CertPattern::Exact(d) => {
                        if self.by_exact.get(d).is_some_and(|cur| cur.uuid == cert_id) {
                            self.by_exact.remove(d);
                        }
                    }
                    CertPattern::Wildcard(base) => {
                        if self
                            .by_wildcard
                            .get(base)
                            .is_some_and(|cur| cur.uuid == cert_id)
                        {
                            self.by_wildcard.remove(base);
                        }
                    }
                }
            }
        }
    }
}

fn split_wildcard_parent(host: &str) -> Option<&str> {
    let (first_label, parent) = host.split_once('.')?;
    if first_label.is_empty() || !parent.contains('.') {
        return None;
    }
    Some(parent)
}
