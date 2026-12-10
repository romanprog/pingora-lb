use std::borrow::Borrow;
use std::fmt;
use std::sync::Arc;

use bytes::Bytes;
use hyper::header::{HeaderName, HeaderValue};
use imbl::HashMap;
use thiserror::Error;
use uuid::Uuid;

use crate::filters::edge_headers::MandatoryHeadersFilter;
use crate::filters::set_headers::SetHeadersFilter;
use crate::filters::shop::{BackendSelectFilter, StaticPageFilter};
use crate::pipeline::L7Pipeline;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Domain(Arc<str>);

impl Domain {
    pub fn parse(raw: &str) -> Option<Self> {
        if tls_hello::is_valid_fqdn(raw).is_err() {
            return None;
        }
        let normalized: Arc<str> = if raw.bytes().any(|b| b.is_ascii_uppercase()) {
            Arc::from(raw.to_ascii_lowercase())
        } else {
            Arc::from(raw)
        };
        Some(Self(normalized))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for Domain {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RouteError {
    #[error("Shop {shop_uuid} has invalid domain: {domain}")]
    InvalidDomain { shop_uuid: Uuid, domain: String },

    #[error("Shop {shop_uuid} has empty domain list")]
    EmptyDomainList { shop_uuid: Uuid },

    #[error("Shop {shop_uuid} has invalid header '{name}': {reason}")]
    InvalidHeader {
        shop_uuid: Uuid,
        name: String,
        reason: String,
    },

    #[error("Shop {shop_uuid} domain {domain} conflicts with existing shop {existing_shop}")]
    DomainsConflict {
        existing_shop: Uuid,
        shop_uuid: Uuid,
        domain: Domain,
    },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ShopMode {
    #[default]
    Active,
    Maintenance,
    Blocked,
}

/// Raw shop definition arriving from MCP before per-shop pipeline compilation.
///
/// `headers` is 100% dynamic — populated directly from MCP's `map<string, string>`
/// without hardcoding any tenant header names in `hproxy`.
#[derive(Debug, Clone)]
pub struct ShopSpec {
    pub uuid: Uuid,
    pub domains: Vec<Domain>,
    pub mode: ShopMode,
    pub backend_id: Arc<str>,
    pub headers: Vec<(HeaderName, HeaderValue)>,
}

impl ShopSpec {
    pub fn try_new<'a>(
        uuid: Uuid,
        raw_domains: impl IntoIterator<Item = &'a str>,
        backend_id: impl Into<Arc<str>>,
    ) -> Result<Self, RouteError> {
        let mut domains = Vec::new();
        for raw in raw_domains {
            let domain = Domain::parse(raw).ok_or_else(|| RouteError::InvalidDomain {
                shop_uuid: uuid,
                domain: raw.to_owned(),
            })?;
            if !domains.contains(&domain) {
                domains.push(domain);
            }
        }

        if domains.is_empty() {
            return Err(RouteError::EmptyDomainList { shop_uuid: uuid });
        }

        Ok(Self {
            uuid,
            domains,
            mode: ShopMode::Active,
            backend_id: backend_id.into(),
            headers: Vec::new(),
        })
    }

    pub fn with_mode(mut self, mode: ShopMode) -> Self {
        self.mode = mode;
        self
    }

    pub fn with_header(mut self, name: &str, value: &str) -> Result<Self, RouteError> {
        let hdr_name =
            HeaderName::from_bytes(name.as_bytes()).map_err(|e| RouteError::InvalidHeader {
                shop_uuid: self.uuid,
                name: name.to_owned(),
                reason: e.to_string(),
            })?;
        let hdr_val = HeaderValue::from_str(value).map_err(|e| RouteError::InvalidHeader {
            shop_uuid: self.uuid,
            name: name.to_owned(),
            reason: e.to_string(),
        })?;
        self.headers.push((hdr_name, hdr_val));
        Ok(self)
    }

    pub fn with_headers<I, K, V>(mut self, entries: I) -> Result<Self, RouteError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        for (k, v) in entries {
            self = self.with_header(k.as_ref(), v.as_ref())?;
        }
        Ok(self)
    }

    /// Compiles this shop specification into an immutable [`ShopConfig`] with a flat [`L7Pipeline`].
    pub fn compile(self, blocked_html: &Bytes, maintenance_html: &Bytes) -> ShopConfig {
        let mut builder = L7Pipeline::builder();

        match self.mode {
            ShopMode::Blocked => {
                // Short-circuit: blocked shops never select an upstream or inject headers.
                builder.push(StaticPageFilter::blocked(blocked_html.clone()));
                return ShopConfig {
                    uuid: self.uuid,
                    domains: self.domains,
                    mode: self.mode,
                    backend_id: self.backend_id,
                    l7: Arc::new(builder.build()),
                };
            }
            ShopMode::Maintenance => {
                builder.push(StaticPageFilter::maintenance(maintenance_html.clone()));
            }
            ShopMode::Active => {}
        }

        builder.push(BackendSelectFilter::new(Arc::clone(&self.backend_id)));

        if !self.headers.is_empty() {
            builder.push(SetHeadersFilter::new(self.headers));
        }

        // MandatoryHeadersFilter runs last so tenant headers cannot spoof X-Real-IP / Challenge.
        builder.push(MandatoryHeadersFilter);

        ShopConfig {
            uuid: self.uuid,
            domains: self.domains,
            mode: self.mode,
            backend_id: self.backend_id,
            l7: Arc::new(builder.build()),
        }
    }
}

#[derive(Debug)]
pub struct ShopConfig {
    pub uuid: Uuid,
    pub domains: Vec<Domain>,
    pub mode: ShopMode,
    pub backend_id: Arc<str>,
    pub l7: Arc<L7Pipeline>,
}

#[derive(Debug)]
pub enum RouteOp {
    Upsert(ShopSpec),
    Remove(Uuid),
}

#[derive(Debug, Default, Clone)]
pub struct RoutingTable {
    by_domain: HashMap<Domain, Arc<ShopConfig>>,
    by_id: HashMap<Uuid, Arc<ShopConfig>>,
}

impl RoutingTable {
    pub fn find_by_id(&self, shop_id: &Uuid) -> Option<Arc<ShopConfig>> {
        self.by_id.get(shop_id).cloned()
    }

    pub fn find_by_host(&self, host: &str) -> Option<Arc<ShopConfig>> {
        if host.bytes().all(|b| !b.is_ascii_uppercase()) {
            return self.by_domain.get(host).cloned();
        }

        let lower = host.to_ascii_lowercase();
        self.by_domain.get(lower.as_str()).cloned()
    }

    pub fn upsert(&mut self, shop: ShopConfig) -> Result<(), RouteError> {
        if shop.domains.is_empty() {
            return Err(RouteError::EmptyDomainList {
                shop_uuid: shop.uuid,
            });
        }

        for domain in &shop.domains {
            if let Some(found) = self.by_domain.get(domain)
                && found.uuid != shop.uuid
            {
                return Err(RouteError::DomainsConflict {
                    existing_shop: found.uuid,
                    shop_uuid: shop.uuid,
                    domain: domain.clone(),
                });
            }
        }

        self.remove(shop.uuid);
        let shop = Arc::new(shop);
        for domain in &shop.domains {
            self.by_domain.insert(domain.clone(), Arc::clone(&shop));
        }
        self.by_id.insert(shop.uuid, shop);
        Ok(())
    }

    pub fn remove(&mut self, shop_id: Uuid) {
        if let Some(old_shop) = self.by_id.remove(&shop_id) {
            for domain in &old_shop.domains {
                if self
                    .by_domain
                    .get(domain)
                    .is_some_and(|cur| cur.uuid == shop_id)
                {
                    self.by_domain.remove(domain);
                }
            }
        }
    }
}
