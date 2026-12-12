use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::{Request, Response};
use uuid::Uuid;

use crate::filters::acme_route::AcmeTechRouteFilter;
use crate::filters::ats_route::AtsRouteFilter;
use crate::filters::blacklist::L7BlacklistFilter;
use crate::filters::denied_paths::DeniedPathsFilter;
use crate::filters::pre_tls::{PreTlsBlacklistFilter, PreTlsIpFlagsFilter, PreTlsRulesFilter};
use crate::filters::real_ip::RealIpFilter;
use crate::filters::response_cache::ResponseCacheFilter;
use crate::filters::set_headers::SetHeadersFilter;
use crate::filters::shop::{
    ApiV2BackendRouteFilter, DefaultBackendRouteFilter, LongRunningRouteFilter, StaticPageFilter,
};
use crate::response_cache::{PendingCacheKey, ResponseCache};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CountryTier {
    Home,
    Trusted,
    Restricted,
    #[default]
    Default,
}

/// Timeout and retry behavior attached to a [`SelectedUpstream::Backend`] route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutePolicy {
    /// Overall request timeout (`None` disables overall timeout for multi-hour imports/exports).
    pub timeout: Option<Duration>,
    /// Stream inactivity timeout.
    pub idle_timeout: Duration,
    /// Maximum connection-level retries (`connect-failure`, `reset`) during KEDA scale-down.
    pub max_connect_retries: u8,
}

impl RoutePolicy {
    pub const STANDARD: Self = Self {
        timeout: Some(Duration::from_secs(600)),
        idle_timeout: Duration::from_secs(300),
        max_connect_retries: 2,
    };

    pub const LONG_RUNNING: Self = Self {
        timeout: None,
        idle_timeout: Duration::from_secs(3600),
        max_connect_retries: 0,
    };
}

impl Default for RoutePolicy {
    fn default() -> Self {
        Self::STANDARD
    }
}

/// Concrete upstream destination produced when the L7 filter pipeline finishes via [`L7Verdict::Route`].
///
/// Notice there is no `Unassigned` state: reaching the upstream executor without a concrete
/// destination and fully prepared request headers is unrepresentable in the type system.
#[derive(Debug, Clone)]
pub enum SelectedUpstream {
    /// MCP technical endpoint (`mcp-api:8088`) for `/.well-known/acme-challenge/*`.
    TechMcpApi,
    /// Standalone ATS cache fleet balanced via `pingora-ketama` consistent hash ring.
    AtsCdn {
        shop_uuid: Uuid,
        cache_generation: u32,
    },
    /// Versioned K8s tenant backend pool (serves both main PHP monolith and `{id}-api-v2` pools).
    Backend {
        pool_id: Arc<str>,
        policy: RoutePolicy,
    },
    /// Cache-filling backend wrapper returned by [`ResponseCacheFilter`] on a cache MISS.
    CachedBackend {
        pool_id: Arc<str>,
        cache: Arc<ResponseCache>,
        cache_key: PendingCacheKey,
        ttl: Duration,
    },
}

/// TCP/TLS connection metadata living for the entire lifetime of a downstream connection.
///
/// Buyer-specific IP, country, and whitelist status live on [`L7Ctx`] because a single HTTP/2
/// connection from Cloudflare multiplexes requests from many distinct end-users (`CF-Connecting-IP`).
#[derive(Debug)]
pub struct ConnCtx {
    pub trace_id: Arc<str>,
    pub peer_addr: SocketAddr,
    /// Guaranteed ASCII lowercase SNI extracted from `PROXY` v2 TLV and verified against `rustls`.
    pub sni: Arc<str>,
    pub ja4: Option<Arc<str>>,
    pub sni_shop_uuid: Option<Uuid>,
    pub is_trusted_cdn: bool,
    pub is_tcp_whitelisted: bool,
    pub tls_version: &'static str,
    pub matched_shadow_rule: Option<Arc<str>>,
}

impl ConnCtx {
    pub fn new(
        trace_id: Arc<str>,
        peer_addr: SocketAddr,
        sni: Arc<str>,
        ja4: Option<Arc<str>>,
        sni_shop_uuid: Option<Uuid>,
    ) -> Self {
        Self {
            trace_id,
            peer_addr,
            sni,
            ja4,
            sni_shop_uuid,
            is_trusted_cdn: false,
            is_tcp_whitelisted: false,
            tls_version: "pre-tls",
            matched_shadow_rule: None,
        }
    }
}

/// Per-HTTP-request stack scratchpad (zero heap allocations, zero inter-filter side-channel state).
#[derive(Debug)]
pub struct L7Ctx<'a> {
    pub conn: &'a ConnCtx,
    /// Populated once the tenant shop is resolved (remains `None` during pre-shop global filters).
    pub shop_uuid: Option<Uuid>,
    pub host: &'a str,
    pub is_https: bool,
    pub real_ip: IpAddr,
    pub is_whitelisted: bool,
    pub country: [u8; 2],
    pub tier: CountryTier,
    pub is_static: bool,
    pub is_api: bool,
    pub matched_shadow_rule: Option<Arc<str>>,
}

impl<'a> L7Ctx<'a> {
    pub fn new(conn: &'a ConnCtx, host: &'a str, is_https: bool) -> Self {
        Self {
            conn,
            shop_uuid: None,
            host,
            is_https,
            real_ip: conn.peer_addr.ip(),
            is_whitelisted: false,
            country: *b"XX",
            tier: CountryTier::Default,
            is_static: false,
            is_api: false,
            matched_shadow_rule: None,
        }
    }
}

// ============================================================================
// Phase 1: Pre-TLS Pipeline (runs once per TCP connection before TLS crypto)
// ============================================================================

#[derive(Debug, PartialEq, Eq)]
pub enum PreTlsVerdict {
    Continue,
    Reject { reason: Arc<str> },
}

pub trait PreTlsFilter: Send + Sync {
    fn apply(&self, conn: &mut ConnCtx) -> PreTlsVerdict;
}

#[derive(Debug)]
pub enum PreTlsStep {
    IpFlags(PreTlsIpFlagsFilter),
    Blacklist(PreTlsBlacklistFilter),
    Rules(PreTlsRulesFilter),
}

impl PreTlsStep {
    #[inline]
    pub fn apply(&self, conn: &mut ConnCtx) -> PreTlsVerdict {
        match self {
            Self::IpFlags(f) => f.apply(conn),
            Self::Blacklist(f) => f.apply(conn),
            Self::Rules(f) => f.apply(conn),
        }
    }
}

impl From<PreTlsIpFlagsFilter> for PreTlsStep {
    fn from(f: PreTlsIpFlagsFilter) -> Self {
        Self::IpFlags(f)
    }
}

impl From<PreTlsBlacklistFilter> for PreTlsStep {
    fn from(f: PreTlsBlacklistFilter) -> Self {
        Self::Blacklist(f)
    }
}

impl From<PreTlsRulesFilter> for PreTlsStep {
    fn from(f: PreTlsRulesFilter) -> Self {
        Self::Rules(f)
    }
}

#[derive(Debug, Default)]
pub struct PreTlsPipeline {
    steps: Box<[PreTlsStep]>,
}

impl PreTlsPipeline {
    pub fn builder() -> PreTlsPipelineBuilder {
        PreTlsPipelineBuilder { steps: Vec::new() }
    }

    #[inline]
    pub fn run(&self, conn: &mut ConnCtx) -> PreTlsVerdict {
        for step in &self.steps {
            if let PreTlsVerdict::Reject { reason } = step.apply(conn) {
                return PreTlsVerdict::Reject { reason };
            }
        }
        PreTlsVerdict::Continue
    }
}

pub struct PreTlsPipelineBuilder {
    steps: Vec<PreTlsStep>,
}

impl PreTlsPipelineBuilder {
    pub fn push(&mut self, filter: impl Into<PreTlsStep>) -> &mut Self {
        self.steps.push(filter.into());
        self
    }

    pub fn build(self) -> PreTlsPipeline {
        PreTlsPipeline {
            steps: self.steps.into_boxed_slice(),
        }
    }
}

// ============================================================================
// Phase 2: L7 HTTP Pipeline (Pre-Shop Global -> Global Protections -> Shop)
// ============================================================================

pub enum L7Verdict {
    Continue,
    /// Boxed so the 144-byte `hyper::Response` does not bloat `L7Verdict` on the 99.9% `Continue` hot path.
    Respond(Box<Response<Full<Bytes>>>),
    Route(SelectedUpstream),
}

impl L7Verdict {
    #[inline]
    pub fn respond(resp: Response<Full<Bytes>>) -> Self {
        Self::Respond(Box::new(resp))
    }
}

/// Phase contract implemented by every L7 HTTP filter module (`src/filters/*.rs`).
///
/// Static `enum` dispatch on [`L7Step`] allows `apply<B>` to stay generic over the request body `B`
/// (`Request<Incoming>` in production, lightweight `Request<()>` in unit tests).
pub trait L7Filter: Send + Sync {
    fn apply<B>(&self, req: &mut Request<B>, ctx: &mut L7Ctx<'_>) -> L7Verdict;
}

#[derive(Debug)]
pub enum L7Step {
    RealIp(RealIpFilter),
    DeniedPaths(DeniedPathsFilter),
    AcmeTechRoute(AcmeTechRouteFilter),
    Blacklist(L7BlacklistFilter),
    StaticPage(StaticPageFilter),
    AtsRoute(AtsRouteFilter),
    SetHeaders(SetHeadersFilter),
    ApiV2BackendRoute(ApiV2BackendRouteFilter),
    LongRunningRoute(LongRunningRouteFilter),
    ResponseCache(ResponseCacheFilter),
    DefaultBackendRoute(DefaultBackendRouteFilter),
}

impl L7Step {
    #[inline]
    pub fn apply<B>(&self, req: &mut Request<B>, ctx: &mut L7Ctx<'_>) -> L7Verdict {
        match self {
            Self::RealIp(f) => f.apply(req, ctx),
            Self::DeniedPaths(f) => f.apply(req, ctx),
            Self::AcmeTechRoute(f) => f.apply(req, ctx),
            Self::Blacklist(f) => f.apply(req, ctx),
            Self::StaticPage(f) => f.apply(req, ctx),
            Self::AtsRoute(f) => f.apply(req, ctx),
            Self::SetHeaders(f) => f.apply(req, ctx),
            Self::ApiV2BackendRoute(f) => f.apply(req, ctx),
            Self::LongRunningRoute(f) => f.apply(req, ctx),
            Self::ResponseCache(f) => f.apply(req, ctx),
            Self::DefaultBackendRoute(f) => f.apply(req, ctx),
        }
    }
}

macro_rules! impl_from_l7_step {
    ($($variant:ident($ty:ty)),+ $(,)?) => {
        $(
            impl From<$ty> for L7Step {
                #[inline]
                fn from(f: $ty) -> Self {
                    Self::$variant(f)
                }
            }
        )+
    };
}

impl_from_l7_step!(
    RealIp(RealIpFilter),
    DeniedPaths(DeniedPathsFilter),
    AcmeTechRoute(AcmeTechRouteFilter),
    Blacklist(L7BlacklistFilter),
    StaticPage(StaticPageFilter),
    AtsRoute(AtsRouteFilter),
    SetHeaders(SetHeadersFilter),
    ApiV2BackendRoute(ApiV2BackendRouteFilter),
    LongRunningRoute(LongRunningRouteFilter),
    ResponseCache(ResponseCacheFilter),
    DefaultBackendRoute(DefaultBackendRouteFilter),
);

#[derive(Debug, Default)]
pub struct L7Pipeline {
    steps: Box<[L7Step]>,
}

impl L7Pipeline {
    pub fn builder() -> L7PipelineBuilder {
        L7PipelineBuilder { steps: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.steps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    #[inline]
    pub fn run<B>(&self, req: &mut Request<B>, ctx: &mut L7Ctx<'_>) -> L7Verdict {
        for step in &self.steps {
            match step.apply(req, ctx) {
                L7Verdict::Continue => {}
                terminal => return terminal,
            }
        }
        L7Verdict::Continue
    }

    #[inline]
    pub fn run_incoming(&self, req: &mut Request<Incoming>, ctx: &mut L7Ctx<'_>) -> L7Verdict {
        self.run(req, ctx)
    }
}

pub struct L7PipelineBuilder {
    steps: Vec<L7Step>,
}

impl L7PipelineBuilder {
    pub fn push(&mut self, filter: impl Into<L7Step>) -> &mut Self {
        self.steps.push(filter.into());
        self
    }

    pub fn build(self) -> L7Pipeline {
        L7Pipeline {
            steps: self.steps.into_boxed_slice(),
        }
    }
}
