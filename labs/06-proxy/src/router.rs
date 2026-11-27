use std::borrow::Borrow;
use std::fmt;
use std::sync::Arc;

use arc_swap::ArcSwap;
use imbl::HashMap;
use rustls_pki_types::DnsName;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Domain(Arc<str>);

impl Domain {
    pub fn parse(raw: &str) -> Option<Self> {
        if !is_valid_fqdn(raw) {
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

// Cloning RoutingTable is O(1) — it only copies two root pointers of the HAMT trees.
#[derive(Debug, Default, Clone)]
pub struct RoutingTable {
    by_domain: HashMap<Domain, Arc<ShopConfig>>,
    by_id: HashMap<Uuid, Arc<ShopConfig>>,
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

    pub fn upsert(&mut self, shop: ShopConfig) -> Result<(), RouteError> {
        if shop.domains.is_empty() {
            return Err(RouteError::EmptyDomainList {
                shop_uuid: shop.uuid,
            });
        }

        // Phase 1: Check conflicts (all `Domain`s are already validated & lowercase!)
        for domain in &shop.domains {
            if let Some(found) = self.owner_of(domain)
                && found.uuid != shop.uuid
            {
                return Err(RouteError::DomainsConflict {
                    existing_shop: found.uuid,
                    shop_uuid: shop.uuid,
                    domain: domain.clone(),
                });
            }
        }

        // Phase 2: Commit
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
                self.by_domain.remove(domain);
            }
        }
    }
}

pub struct DynamicRouter {
    active: ArcSwap<RoutingTable>,
}

impl DynamicRouter {
    pub fn new(initial: RoutingTable) -> Self {
        Self {
            active: ArcSwap::from_pointee(initial),
        }
    }

    pub fn find_by_id(&self, shop_id: &Uuid) -> Option<Arc<ShopConfig>> {
        self.active.load().find_by_id(shop_id)
    }

    pub fn find_by_host(&self, host: &str) -> Option<Arc<ShopConfig>> {
        self.active.load().find_by_host(host)
    }

    pub fn apply_batch(&self, ops: impl IntoIterator<Item = RouteOp>) -> Result<(), RouteError> {
        let mut table = self.active.load().as_ref().clone();
        for op in ops {
            match op {
                RouteOp::Upsert(shop) => table.upsert(shop)?,
                RouteOp::Remove(shop_id) => table.remove(shop_id),
            }
        }
        self.active.store(Arc::new(table));
        Ok(())
    }
}

fn is_valid_fqdn(s: &str) -> bool {
    !s.ends_with('.') && s.contains('.') && DnsName::try_from(s).is_ok()
}
