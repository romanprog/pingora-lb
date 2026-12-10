use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderValue, RETRY_AFTER};
use hyper::{Request, Response, StatusCode};

use crate::pipeline::{ClientFlags, L7Ctx, L7Filter, L7Verdict, UpstreamTarget};

/// Serves a pre-rendered HTML page for `Blocked` (`429`) or `Maintenance` (`503`) tenant shops.
///
/// `Bytes::clone` is an atomic reference-count increment (zero HTML body copies per request).
#[derive(Debug, Clone)]
pub struct StaticPageFilter {
    status: StatusCode,
    body: Bytes,
    retry_after: HeaderValue,
    exclude_mask: ClientFlags,
}

impl StaticPageFilter {
    /// Blocked shop: returns `429 Too Many Requests` (`Retry-After: 3600`) to all visitors.
    pub fn blocked(html: Bytes) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            body: html,
            retry_after: HeaderValue::from_static("3600"),
            exclude_mask: ClientFlags::NONE,
        }
    }

    /// Maintenance shop: returns `503 Service Unavailable` (`Retry-After: 120`),
    /// allowing `WHITELISTED` QA/admin IPs to bypass maintenance and test the live shop.
    pub fn maintenance(html: Bytes) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            body: html,
            retry_after: HeaderValue::from_static("120"),
            exclude_mask: ClientFlags::WHITELISTED,
        }
    }
}

impl L7Filter for StaticPageFilter {
    #[inline]
    fn apply<B>(&self, _req: &mut Request<B>, ctx: &mut L7Ctx<'_>) -> L7Verdict {
        if ctx.flags.intersects(self.exclude_mask) {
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
        L7Verdict::Respond(resp)
    }
}

/// Assigns the shop's K8s backend pool unless an earlier global filter already routed the request
/// (for example, `AtsRouteFilter` setting `UpstreamTarget::AtsKetama`).
#[derive(Debug, Clone)]
pub struct BackendSelectFilter {
    backend_id: Arc<str>,
}

impl BackendSelectFilter {
    pub fn new(backend_id: Arc<str>) -> Self {
        Self { backend_id }
    }
}

impl L7Filter for BackendSelectFilter {
    #[inline]
    fn apply<B>(&self, _req: &mut Request<B>, ctx: &mut L7Ctx<'_>) -> L7Verdict {
        if matches!(ctx.upstream, UpstreamTarget::Unassigned) {
            ctx.upstream = UpstreamTarget::Backend(Arc::clone(&self.backend_id));
        }
        L7Verdict::Continue
    }
}
