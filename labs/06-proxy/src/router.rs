use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;

#[derive(Debug)]
pub struct ShopConfig {
    pub id: u32,
    pub shop_name: Arc<str>,
    pub domains: Box<[Arc<str>]>,
}

#[derive(Debug, Default)]
pub struct RoutingTable {
    domains: HashMap<Arc<str>, Arc<ShopConfig>>,
}

impl RoutingTable {
    pub fn resolve(&self, raw_host: &str) -> Option<Arc<ShopConfig>> {
        let host = strip_port(raw_host);

        if host.bytes().all(|b| !b.is_ascii_uppercase()) {
            return self.domains.get(host).cloned();
        }

        let lower = host.to_ascii_lowercase();
        self.domains.get(lower.as_str()).cloned()
    }
}

fn strip_port(host: &str) -> &str {
    match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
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

    pub fn lookup(&self, host: &str) -> Option<Arc<ShopConfig>> {
        let snapshot = self.active.load();
        snapshot.resolve(host)
    }

    pub fn upsert_shop(&self, shop: ShopConfig) {
        let shop = Arc::new(shop);
        let current = self.active.load();
        let mut next_domains = current.domains.clone();

        for &domain in shop.as_ref().domains.iter() {
            let key: Arc<str> = Arc::from(domain.to_ascii_lowercase());
            next_domains.insert(key, Arc::clone(&shop));
        }

        self.active.store(Arc::new(RoutingTable {
            domains: next_domains,
        }));
    }
}