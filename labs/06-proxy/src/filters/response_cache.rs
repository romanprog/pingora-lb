use std::sync::Arc;
use std::time::Duration;

use hyper::header::USER_AGENT;
use hyper::{Method, Request};
use uuid::Uuid;

use crate::pipeline::{L7Ctx, L7Filter, L7Verdict, SelectedUpstream};
use crate::response_cache::ResponseCache;

/// Exact User-Agent string of Facebook's link/catalog crawler cached for 5 minutes in RAM.
pub const FB_BOT_USER_AGENT: &str =
    "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)";
pub const FB_BOT_DEFAULT_TTL: Duration = Duration::from_secs(300);

/// Short-TTL in-memory micro-cache filter (`Step 6` of `shop.l7`, right before `DefaultBackendRouteFilter`).
///
/// - **Non-matching request:** returns [`L7Verdict::Continue`].
/// - **Cache HIT:** returns [`L7Verdict::Respond`] directly from RAM (`Bytes::clone`).
/// - **Cache MISS:** `req` already has all shop backend headers from `SetHeadersFilter`; returns
///   [`L7Verdict::Route`] with [`SelectedUpstream::CachedBackend`] so the upstream executor fetches
///   and populates the cache without polluting [`L7Ctx`] with side-channel state.
#[derive(Debug, Clone)]
pub struct ResponseCacheFilter {
    shop_uuid: Uuid,
    backend_pool_id: Arc<str>,
    cache: Arc<ResponseCache>,
    expected_user_agent: Arc<str>,
    ttl: Duration,
}

impl ResponseCacheFilter {
    pub fn fb_bot(shop_uuid: Uuid, backend_pool_id: Arc<str>, cache: Arc<ResponseCache>) -> Self {
        Self {
            shop_uuid,
            backend_pool_id,
            cache,
            expected_user_agent: Arc::from(FB_BOT_USER_AGENT),
            ttl: FB_BOT_DEFAULT_TTL,
        }
    }

    #[inline]
    fn is_cacheable<B>(&self, req: &Request<B>) -> bool {
        if !matches!(*req.method(), Method::GET | Method::HEAD) {
            return false;
        }

        req.headers()
            .get(USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ua| ua == self.expected_user_agent.as_ref())
    }
}

impl L7Filter for ResponseCacheFilter {
    #[inline]
    fn apply<B>(&self, req: &mut Request<B>, ctx: &mut L7Ctx<'_>) -> L7Verdict {
        if !self.is_cacheable(req) {
            return L7Verdict::Continue;
        }

        let path_and_query = req
            .uri()
            .path_and_query()
            .map_or_else(|| req.uri().path(), |pq| pq.as_str());

        if let Some(cached_resp) = self.cache.get(self.shop_uuid, ctx.host, path_and_query) {
            return L7Verdict::respond(cached_resp);
        }

        let cache_key = self
            .cache
            .prepare_miss_key(self.shop_uuid, ctx.host, path_and_query);

        L7Verdict::Route(SelectedUpstream::CachedBackend {
            pool_id: Arc::clone(&self.backend_pool_id),
            cache: Arc::clone(&self.cache),
            cache_key,
            ttl: self.ttl,
        })
    }
}
