use std::net::{IpAddr, SocketAddr};
use std::ops::{BitOr, BitOrAssign};
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::{Request, Response};
use uuid::Uuid;

use crate::filters::ats_route::AtsRouteFilter;
use crate::filters::blacklist::L7BlacklistFilter;
use crate::filters::denied_paths::DeniedPathsFilter;
use crate::filters::edge_headers::MandatoryHeadersFilter;
use crate::filters::pre_tls::{PreTlsBlacklistFilter, PreTlsIpFlagsFilter, PreTlsRulesFilter};
use crate::filters::real_ip::RealIpAndFlagsFilter;
use crate::filters::set_headers::SetHeadersFilter;
use crate::filters::shop::{BackendSelectFilter, StaticPageFilter};

/// Compact 1-byte bitmask storing client trust classifications on [`L7Ctx`].
///
/// Using bitflags + per-filter `exclude_mask` instead of an early-return `Allow` verdict
/// guarantees that whitelisted requests never skip downstream routing or header-mutation filters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientFlags(u8);

impl ClientFlags {
    pub const NONE: Self = Self(0);
    /// Internal infrastructure, office, or QA IPs (bypasses rate limits, maintenance pages, and blacklists).
    pub const WHITELISTED: Self = Self(1 << 0);
    /// Verified search/social crawler CIDRs (Googlebot, Bingbot, Meta ASN); logged as `X-Bot-Whitelisted`.
    pub const BOT_WHITELISTED: Self = Self(1 << 1);

    #[inline(always)]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline(always)]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[inline(always)]
    pub const fn intersects(self, mask: Self) -> bool {
        (self.0 & mask.0) != 0
    }
}

impl BitOr for ClientFlags {
    type Output = Self;

    #[inline(always)]
    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOrAssign for ClientFlags {
    #[inline(always)]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CountryTier {
    Home,
    Trusted,
    Restricted,
    #[default]
    Default,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ChallengeMode {
    #[default]
    None,
    Soft,
    Hard,
}

/// Upstream destination selected during the L7 filter pipeline.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum UpstreamTarget {
    #[default]
    Unassigned,
    /// Standalone ATS cache fleet balanced via consistent Ketama hash ring.
    AtsKetama,
    /// Versioned K8s tenant backend pool (e.g. `"bk-4-16-2"`).
    Backend(Arc<str>),
}

/// TCP/TLS connection metadata living for the entire lifetime of a downstream connection.
///
/// Note: Because a single HTTP/2 connection from a trusted CDN (Cloudflare) multiplexes
/// requests from many distinct end-users (`CF-Connecting-IP`), buyer-specific IP, country,
/// and whitelist flags live on [`L7Ctx`], while `ConnCtx` tracks only TCP peer properties.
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

/// Per-HTTP-request stack scratchpad (zero heap allocations).
#[derive(Debug)]
pub struct L7Ctx<'a> {
    pub conn: &'a ConnCtx,
    pub shop_uuid: Uuid,
    pub host: &'a str,
    pub is_https: bool,
    pub real_ip: IpAddr,
    pub flags: ClientFlags,
    pub country: [u8; 2],
    pub tier: CountryTier,
    pub is_static: bool,
    pub is_api: bool,
    pub challenge: ChallengeMode,
    pub matched_shadow_rule: Option<Arc<str>>,
    pub upstream: UpstreamTarget,
}

impl<'a> L7Ctx<'a> {
    pub fn new(conn: &'a ConnCtx, shop_uuid: Uuid, host: &'a str, is_https: bool) -> Self {
        Self {
            conn,
            shop_uuid,
            host,
            is_https,
            real_ip: conn.peer_addr.ip(),
            flags: ClientFlags::NONE,
            country: *b"XX",
            tier: CountryTier::Default,
            is_static: false,
            is_api: false,
            challenge: ChallengeMode::None,
            matched_shadow_rule: None,
            upstream: UpstreamTarget::Unassigned,
        }
    }
}

// ============================================================================
// Phase A: Pre-TLS Pipeline (runs once per TCP connection before TLS crypto)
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
// Phase C: L7 HTTP Pipeline (runs once per HTTP request: Global -> Shop)
// ============================================================================

pub enum L7Verdict {
    Continue,
    Respond(Response<Full<Bytes>>),
}

/// Phase contract implemented by every L7 HTTP filter module (`src/filters/*.rs`).
///
/// Because [`L7Step`] uses static `enum` dispatch rather than `dyn L7Filter`, `apply<B>` can be
/// generic over the request body `B`. Production passes Hyper's `Request<Incoming>`, while unit
/// tests can construct lightweight `Request<()>` values without opening real sockets.
pub trait L7Filter: Send + Sync {
    fn apply<B>(&self, req: &mut Request<B>, ctx: &mut L7Ctx<'_>) -> L7Verdict;
}

#[derive(Debug)]
pub enum L7Step {
    RealIpAndFlags(RealIpAndFlagsFilter),
    DeniedPaths(DeniedPathsFilter),
    Blacklist(L7BlacklistFilter),
    AtsRoute(AtsRouteFilter),
    StaticPage(StaticPageFilter),
    SelectBackend(BackendSelectFilter),
    SetHeaders(SetHeadersFilter),
    MandatoryHeaders(MandatoryHeadersFilter),
}

impl L7Step {
    #[inline]
    pub fn apply<B>(&self, req: &mut Request<B>, ctx: &mut L7Ctx<'_>) -> L7Verdict {
        match self {
            Self::RealIpAndFlags(f) => f.apply(req, ctx),
            Self::DeniedPaths(f) => f.apply(req, ctx),
            Self::Blacklist(f) => f.apply(req, ctx),
            Self::AtsRoute(f) => f.apply(req, ctx),
            Self::StaticPage(f) => f.apply(req, ctx),
            Self::SelectBackend(f) => f.apply(req, ctx),
            Self::SetHeaders(f) => f.apply(req, ctx),
            Self::MandatoryHeaders(f) => f.apply(req, ctx),
        }
    }
}

impl From<RealIpAndFlagsFilter> for L7Step {
    fn from(f: RealIpAndFlagsFilter) -> Self {
        Self::RealIpAndFlags(f)
    }
}

impl From<DeniedPathsFilter> for L7Step {
    fn from(f: DeniedPathsFilter) -> Self {
        Self::DeniedPaths(f)
    }
}

impl From<L7BlacklistFilter> for L7Step {
    fn from(f: L7BlacklistFilter) -> Self {
        Self::Blacklist(f)
    }
}

impl From<AtsRouteFilter> for L7Step {
    fn from(f: AtsRouteFilter) -> Self {
        Self::AtsRoute(f)
    }
}

impl From<StaticPageFilter> for L7Step {
    fn from(f: StaticPageFilter) -> Self {
        Self::StaticPage(f)
    }
}

impl From<BackendSelectFilter> for L7Step {
    fn from(f: BackendSelectFilter) -> Self {
        Self::SelectBackend(f)
    }
}

impl From<SetHeadersFilter> for L7Step {
    fn from(f: SetHeadersFilter) -> Self {
        Self::SetHeaders(f)
    }
}

impl From<MandatoryHeadersFilter> for L7Step {
    fn from(f: MandatoryHeadersFilter) -> Self {
        Self::MandatoryHeaders(f)
    }
}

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
            if let L7Verdict::Respond(resp) = step.apply(req, ctx) {
                return L7Verdict::Respond(resp);
            }
        }
        L7Verdict::Continue
    }

    /// Convenience specialization for Hyper's `Request<Incoming>` on the server hot path.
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
