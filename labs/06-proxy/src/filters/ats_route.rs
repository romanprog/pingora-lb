use hyper::Request;
use hyper::header::{HeaderName, HeaderValue};
use uuid::Uuid;

use crate::pipeline::{L7Ctx, L7Filter, L7Verdict, SelectedUpstream};

const HDR_PROJECT_UUID: HeaderName = HeaderName::from_static("x-project-uuid");
const HDR_CACHE_GEN: HeaderName = HeaderName::from_static("x-cache-gen");

/// Per-shop CDN static image/favicon filter (`Step 2` of `shop.l7`, **before** `SetHeadersFilter`).
///
/// When a request matches a static CDN path, this filter attaches **only** the two fixed ATS
/// cache headers (`x-project-uuid` and `x-cache-gen`) and returns `L7Verdict::Route(AtsCdn)`
/// immediately — guaranteeing secret backend headers (`x-db-master`, etc.) never run on CDN requests.
#[derive(Debug, Clone)]
pub struct AtsRouteFilter {
    shop_uuid: Uuid,
    cache_generation: u32,
    uuid_hdr: HeaderValue,
    cache_gen_hdr: HeaderValue,
}

impl AtsRouteFilter {
    pub fn new(shop_uuid: Uuid, cache_generation: u32) -> Self {
        let uuid_hdr =
            HeaderValue::from_str(&shop_uuid.to_string()).expect("UUID string is valid ASCII");
        let cache_gen_hdr =
            HeaderValue::from_str(&cache_generation.to_string()).expect("u32 is valid ASCII");
        Self {
            shop_uuid,
            cache_generation,
            uuid_hdr,
            cache_gen_hdr,
        }
    }

    #[inline]
    fn is_ats_cdn_path(path: &str) -> bool {
        let bytes = path.as_bytes();
        starts_with_ignore_ascii_case(bytes, b"/content/images/")
            || starts_with_ignore_ascii_case(bytes, b"/images/")
            || starts_with_ignore_ascii_case(bytes, b"/assets/favicon.ico")
    }
}

impl L7Filter for AtsRouteFilter {
    #[inline]
    fn apply<B>(&self, req: &mut Request<B>, ctx: &mut L7Ctx<'_>) -> L7Verdict {
        if !Self::is_ats_cdn_path(req.uri().path()) {
            return L7Verdict::Continue;
        }

        ctx.is_static = true;
        let headers = req.headers_mut();
        headers.insert(HDR_PROJECT_UUID, self.uuid_hdr.clone());
        headers.insert(HDR_CACHE_GEN, self.cache_gen_hdr.clone());

        L7Verdict::Route(SelectedUpstream::AtsCdn {
            shop_uuid: self.shop_uuid,
            cache_generation: self.cache_generation,
        })
    }
}

#[inline]
fn starts_with_ignore_ascii_case(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}
