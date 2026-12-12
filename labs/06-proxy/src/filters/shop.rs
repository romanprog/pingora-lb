use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderValue, RETRY_AFTER};
use hyper::{Request, Response, StatusCode};

use crate::pipeline::{L7Ctx, L7Filter, L7Verdict, RoutePolicy, SelectedUpstream};

/// Serves a pre-rendered HTML page for `Blocked` (`429`) or `Maintenance` (`503`) tenant shops.
///
/// `Bytes::clone` is an atomic reference-count increment (zero HTML body copies per request).
#[derive(Debug, Clone)]
pub struct StaticPageFilter {
    status: StatusCode,
    body: Bytes,
    retry_after: HeaderValue,
    allow_whitelist_bypass: bool,
}

impl StaticPageFilter {
    /// Blocked shop: returns `429 Too Many Requests` (`Retry-After: 3600`) to all visitors.
    pub fn blocked(html: Bytes) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            body: html,
            retry_after: HeaderValue::from_static("3600"),
            allow_whitelist_bypass: false,
        }
    }

    /// Maintenance shop: returns `503 Service Unavailable` (`Retry-After: 120`),
    /// allowing `is_whitelisted` QA/admin IPs to bypass maintenance and test the live shop.
    pub fn maintenance(html: Bytes) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            body: html,
            retry_after: HeaderValue::from_static("120"),
            allow_whitelist_bypass: true,
        }
    }
}

impl L7Filter for StaticPageFilter {
    #[inline]
    fn apply<B>(&self, _req: &mut Request<B>, ctx: &mut L7Ctx<'_>) -> L7Verdict {
        if self.allow_whitelist_bypass && ctx.is_whitelisted {
            return L7Verdict::Continue;
        }

        let mut resp = Response::new(Full::new(self.body.clone()));
        *resp.status_mut() = self.status;
        let headers = resp.headers_mut();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        headers.insert(
            CACHE_CONTROL,
            HeaderValue::from_static("no-cache, no-store, must-revalidate"),
        );
        headers.insert(RETRY_AFTER, self.retry_after.clone());
        L7Verdict::respond(resp)
    }
}

/// Routes `/api/v2` and `/api/v2/*` to the shop's dedicated API-v2 backend pool when active.
///
/// Boundary-safe matching guarantees `/api/v20` or `/api/v2_legacy` does not match.
#[derive(Debug, Clone)]
pub struct ApiV2BackendRouteFilter {
    api_v2_pool_id: Arc<str>,
}

impl ApiV2BackendRouteFilter {
    pub fn new(api_v2_pool_id: Arc<str>) -> Self {
        Self { api_v2_pool_id }
    }
}

impl L7Filter for ApiV2BackendRouteFilter {
    #[inline]
    fn apply<B>(&self, req: &mut Request<B>, ctx: &mut L7Ctx<'_>) -> L7Verdict {
        let path = req.uri().path();
        if path == "/api/v2" || path.starts_with("/api/v2/") {
            ctx.is_api = true;
            return L7Verdict::Route(SelectedUpstream::Backend {
                pool_id: Arc::clone(&self.api_v2_pool_id),
                policy: RoutePolicy::STANDARD,
            });
        }
        L7Verdict::Continue
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LongRunningMatch {
    Exact(Arc<str>),
    Prefix(Arc<str>),
}

impl LongRunningMatch {
    #[inline]
    pub fn matches(&self, path: &str) -> bool {
        match self {
            Self::Exact(exact) => path == exact.as_ref(),
            Self::Prefix(pfx) => path.starts_with(pfx.as_ref()),
        }
    }
}

/// Routes long-running import/feed endpoints to the shop's main backend pool with [`RoutePolicy::LONG_RUNNING`]
/// (no overall route timeout, 0 retries) **before** `ResponseCacheFilter` runs.
#[derive(Debug, Clone)]
pub struct LongRunningRouteFilter {
    pool_id: Arc<str>,
    matchers: Box<[LongRunningMatch]>,
}

impl LongRunningRouteFilter {
    pub fn new(pool_id: Arc<str>, matchers: Vec<LongRunningMatch>) -> Self {
        Self {
            pool_id,
            matchers: matchers.into_boxed_slice(),
        }
    }
}

impl L7Filter for LongRunningRouteFilter {
    #[inline]
    fn apply<B>(&self, req: &mut Request<B>, _ctx: &mut L7Ctx<'_>) -> L7Verdict {
        let path = req.uri().path();
        if self.matchers.iter().any(|m| m.matches(path)) {
            return L7Verdict::Route(SelectedUpstream::Backend {
                pool_id: Arc::clone(&self.pool_id),
                policy: RoutePolicy::LONG_RUNNING,
            });
        }
        L7Verdict::Continue
    }
}

/// Terminal catch-all filter of every active `shop.l7` pipeline.
#[derive(Debug, Clone)]
pub struct DefaultBackendRouteFilter {
    pool_id: Arc<str>,
}

impl DefaultBackendRouteFilter {
    pub fn new(pool_id: Arc<str>) -> Self {
        Self { pool_id }
    }
}

impl L7Filter for DefaultBackendRouteFilter {
    #[inline]
    fn apply<B>(&self, _req: &mut Request<B>, _ctx: &mut L7Ctx<'_>) -> L7Verdict {
        L7Verdict::Route(SelectedUpstream::Backend {
            pool_id: Arc::clone(&self.pool_id),
            policy: RoutePolicy::STANDARD,
        })
    }
}
