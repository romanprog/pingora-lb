use hyper::Request;

use crate::pipeline::{L7Ctx, L7Filter, L7Verdict, UpstreamTarget};

/// Routes CDN static image & favicon paths to the standalone ATS Ketama cache ring.
#[derive(Debug, Clone, Copy, Default)]
pub struct AtsRouteFilter;

impl AtsRouteFilter {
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
        if Self::is_ats_cdn_path(req.uri().path()) {
            ctx.is_static = true;
            ctx.upstream = UpstreamTarget::AtsKetama;
        }
        L7Verdict::Continue
    }
}

#[inline]
fn starts_with_ignore_ascii_case(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}
