use std::borrow::Borrow;
use std::fmt;
use std::sync::Arc;

use bytes::Bytes;
use hyper::header::{HeaderName, HeaderValue};
use imbl::HashMap;
use thiserror::Error;
use uuid::Uuid;

use crate::filters::ats_route::AtsRouteFilter;
use crate::filters::real_ip::is_reserved_edge_header;
use crate::filters::response_cache::ResponseCacheFilter;
use crate::filters::set_headers::SetHeadersFilter;
use crate::filters::shop::{
    ApiV2BackendRouteFilter, DefaultBackendRouteFilter, LongRunningMatch, LongRunningRouteFilter,
    StaticPageFilter,
};
use crate::pipeline::L7Pipeline;
use crate::response_cache::ResponseCache;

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

    #[error("Shop {shop_uuid} attempted to override reserved edge header '{name}'")]
    ReservedEdgeHeader { shop_uuid: Uuid, name: String },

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
#[derive(Debug, Clone)]
pub struct ShopSpec {
    pub uuid: Uuid,
    pub domains: Vec<Domain>,
    pub mode: ShopMode,
    pub backend_id: Arc<str>,
    pub api_v2_backend_id: Option<Arc<str>>,
    pub cache_generation: u32,
    pub fb_bot_cache_enabled: bool,
    /// Dynamic `map<string, string>` of tenant backend headers sent by MCP (`x-db-master`, Redis, vars).
    pub backend_headers: Vec<(HeaderName, HeaderValue)>,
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
            api_v2_backend_id: None,
            cache_generation: 0,
            fb_bot_cache_enabled: true,
            backend_headers: Vec::new(),
        })
    }

    pub fn with_mode(mut self, mode: ShopMode) -> Self {
        self.mode = mode;
        self
    }

    pub fn with_api_v2_backend(mut self, api_v2_pool_id: impl Into<Arc<str>>) -> Self {
        self.api_v2_backend_id = Some(api_v2_pool_id.into());
        self
    }

    pub fn with_cache_generation(mut self, cache_generation: u32) -> Self {
        self.cache_generation = cache_generation;
        self
    }

    pub fn with_fb_bot_cache(mut self, enabled: bool) -> Self {
        self.fb_bot_cache_enabled = enabled;
        self
    }

    pub fn with_header(mut self, name: &str, value: &str) -> Result<Self, RouteError> {
        let hdr_name =
            HeaderName::from_bytes(name.as_bytes()).map_err(|e| RouteError::InvalidHeader {
                shop_uuid: self.uuid,
                name: name.to_owned(),
                reason: e.to_string(),
            })?;

        if is_reserved_edge_header(&hdr_name) {
            return Err(RouteError::ReservedEdgeHeader {
                shop_uuid: self.uuid,
                name: name.to_owned(),
            });
        }

        let hdr_val = HeaderValue::from_str(value).map_err(|e| RouteError::InvalidHeader {
            shop_uuid: self.uuid,
            name: name.to_owned(),
            reason: e.to_string(),
        })?;
        self.backend_headers.push((hdr_name, hdr_val));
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

    /// Compiles this shop specification into a flat, self-contained [`L7Pipeline`]:
    ///
    /// 1. `StaticPageFilter` (if `Blocked` -> exits early; if `Maintenance` -> QA whitelist bypass)
    /// 2. `AtsRouteFilter` (sets `x-project-uuid` & `x-cache-gen`, exits via `Route(AtsCdn)`)
    /// 3. `SetHeadersFilter` (safe zone: adds all secret `backend_headers` for K8s backends)
    /// 4. `ApiV2BackendRouteFilter` (if `api_v2` active -> exits via `Route(Backend(api_v2))`)
    /// 5. `LongRunningRouteFilter` (if configured -> exits via `Route(Backend(LONG_RUNNING))`)
    /// 6. `ResponseCacheFilter` (if enabled -> HIT `Respond(200)` or MISS `Route(CachedBackend)`)
    /// 7. `DefaultBackendRouteFilter` (catch-all -> `Route(Backend(STANDARD))`)
    pub fn compile(
        self,
        blocked_html: &Bytes,
        maintenance_html: &Bytes,
        long_running_routes: &[LongRunningMatch],
        response_cache: &Arc<ResponseCache>,
    ) -> ShopConfig {
        let mut builder = L7Pipeline::builder();

        match self.mode {
            ShopMode::Blocked => {
                builder.push(StaticPageFilter::blocked(blocked_html.clone()));
                return ShopConfig {
                    uuid: self.uuid,
                    domains: self.domains,
                    mode: self.mode,
                    l7: Arc::new(builder.build()),
                };
            }
            ShopMode::Maintenance => {
                builder.push(StaticPageFilter::maintenance(maintenance_html.clone()));
            }
            ShopMode::Active => {}
        }

        // Step 2: Static CDN images exit here BEFORE secret backend headers are added.
        builder.push(AtsRouteFilter::new(self.uuid, self.cache_generation));

        // Step 3: Safe to attach all dynamic MCP backend headers (DB/Redis/Variables).
        if !self.backend_headers.is_empty() {
            builder.push(SetHeadersFilter::new(self.backend_headers));
        }

        // Step 4: Dedicated API-v2 pod pool (before long-running `/api/` prefixes).
        if let Some(api_v2_pool) = self.api_v2_backend_id {
            builder.push(ApiV2BackendRouteFilter::new(api_v2_pool));
        }

        // Step 5: Long-running import/feed routes (before RAM response cache).
        if !long_running_routes.is_empty() {
            builder.push(LongRunningRouteFilter::new(
                Arc::clone(&self.backend_id),
                long_running_routes.to_vec(),
            ));
        }

        // Step 6: Short-TTL in-memory response cache (HIT -> Respond, MISS -> CachedBackend).
        if self.fb_bot_cache_enabled {
            builder.push(ResponseCacheFilter::fb_bot(
                self.uuid,
                Arc::clone(&self.backend_id),
                Arc::clone(response_cache),
            ));
        }

        // Step 7: Catch-all default monolith backend.
        builder.push(DefaultBackendRouteFilter::new(self.backend_id));

        ShopConfig {
            uuid: self.uuid,
            domains: self.domains,
            mode: self.mode,
            l7: Arc::new(builder.build()),
        }
    }
}

#[derive(Debug)]
pub struct ShopConfig {
    pub uuid: Uuid,
    pub domains: Vec<Domain>,
    pub mode: ShopMode,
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
