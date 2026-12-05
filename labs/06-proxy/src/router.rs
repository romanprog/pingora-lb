use std::borrow::Borrow;
use std::fmt;
use std::sync::Arc;
use tls_hello;

use imbl::HashMap as ImHashMap;
use std::collections::HashMap as StdHashMap; // Or `ahash::AHashMap` for even faster lookups
use uuid::Uuid;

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

// Lets `HashMap<Domain, Arc<ShopConfig>>` do zero-allocation `.get(host_str)`!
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteError {
    InvalidDomain {
        shop_uuid: Uuid,
        domain: Arc<str>,
    },
    EmptyDomainList {
        shop_uuid: Uuid,
    },
    DomainsConflict {
        existing_shop: Uuid,
        shop_uuid: Uuid,
        domain: Domain,
    },
}

impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDomain { shop_uuid, domain } => {
                write!(f, "Shop {shop_uuid} has invalid domain: {domain}")
            }
            Self::EmptyDomainList { shop_uuid } => {
                write!(f, "Shop {shop_uuid} has empty domain list")
            }
            Self::DomainsConflict {
                existing_shop,
                shop_uuid,
                domain,
            } => write!(
                f,
                "Shop {shop_uuid} has domain {domain} which conflicts with existing shop {existing_shop}"
            ),
        }
    }
}

impl std::error::Error for RouteError {}

#[derive(Debug)]
pub struct ShopConfig {
    pub uuid: Uuid,
    pub domains: Vec<Domain>,
}

impl ShopConfig {
    /// Parses raw domain strings into validated, lowercase `Domain` instances.
    pub fn try_new<'a>(
        uuid: Uuid,
        raw_domains: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, RouteError> {
        let mut domains = Vec::new();
        for raw in raw_domains {
            let domain = Domain::parse(raw).ok_or_else(|| RouteError::InvalidDomain {
                shop_uuid: uuid,
                domain: Arc::from(raw),
            })?;
            domains.push(domain);
        }

        if domains.is_empty() {
            return Err(RouteError::EmptyDomainList { shop_uuid: uuid });
        }

        Ok(Self { uuid, domains })
    }
}

#[derive(Debug)]
pub enum RouteOp {
    Upsert(ShopConfig),
    Remove(Uuid),
}

#[derive(Debug, Default, Clone)]
pub struct RoutingTable {
    /// Source of truth: persistent map (`Clone` is O(1)).
    by_id: ImHashMap<Uuid, Arc<ShopConfig>>,
    /// Derived read-only lookup index wrapped in `Arc` (`Clone` is O(1), lookup is flat O(1)).
    by_domain: Arc<StdHashMap<Domain, Arc<ShopConfig>>>,
}

impl RoutingTable {
    pub fn find_by_id(&self, shop_id: &Uuid) -> Option<Arc<ShopConfig>> {
        self.by_id.get(shop_id).cloned()
    }

    fn owner_of(&self, domain: &Domain) -> Option<&ShopConfig> {
        self.by_domain.get(domain).map(Arc::as_ref)
    }

    pub fn find_by_host(&self, host: &str) -> Option<Arc<ShopConfig>> {
        if host.bytes().all(|b| !b.is_ascii_uppercase()) {
            // `Borrow<str>` on `Domain` works right here!
            return self.by_domain.get(host).cloned();
        }

        let lower = host.to_ascii_lowercase();
        self.by_domain.get(lower.as_str()).cloned()
    }
    // Stage A (inside batch): mutate ONLY `by_id` in ANY order! Zero order dependencies!
    pub fn stage_upsert(&mut self, shop: ShopConfig) -> Result<(), RouteError> {
        if shop.domains.is_empty() {
            return Err(RouteError::EmptyDomainList {
                shop_uuid: shop.uuid,
            });
        }
        self.by_id.insert(shop.uuid, Arc::new(shop));
        Ok(())
    }

    pub fn stage_remove(&mut self, shop_id: Uuid) {
        self.by_id.remove(&shop_id);
    }

    // Stage B (called ONCE at the end of `apply_delta_batch` if any route changed):
    // Rebuilds flat index AND validates global domain uniqueness in one pass!
    pub fn rebuild_and_validate(&mut self) -> Result<(), RouteError> {
        let mut index = StdHashMap::with_capacity(self.by_id.len() * 2);

        for shop in self.by_id.values() {
            for domain in &shop.domains {
                if let Some(existing) = index.insert(domain.clone(), Arc::clone(shop)) {
                    return Err(RouteError::DomainsConflict {
                        existing_shop: existing.uuid,
                        shop_uuid: shop.uuid,
                        domain: domain.clone(),
                    });
                }
            }
        }

        self.by_domain = Arc::new(index);
        Ok(())
    }
}
