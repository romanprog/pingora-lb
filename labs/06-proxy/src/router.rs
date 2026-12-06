use std::borrow::Borrow;
use std::fmt;
use std::sync::Arc;

use imbl::HashMap;
use thiserror::Error;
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

    #[error("Shop {shop_uuid} domain {domain} conflicts with existing shop {existing_shop}")]
    DomainsConflict {
        existing_shop: Uuid,
        shop_uuid: Uuid,
        domain: Domain,
    },
}

#[derive(Debug)]
pub struct ShopConfig {
    pub uuid: Uuid,
    pub domains: Vec<Domain>,
}

impl ShopConfig {
    pub fn try_new<'a>(
        uuid: Uuid,
        raw_domains: impl IntoIterator<Item = &'a str>,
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
