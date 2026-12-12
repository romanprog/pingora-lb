use std::sync::Arc;

use bytes::Bytes;
use hyper::{Request, StatusCode};

use crate::filters::plain_error_response;
use crate::ip_set::IpSet;
use crate::pipeline::{L7Ctx, L7Filter, L7Verdict};

/// Evaluates `ip_blacklist` at L7 against [`L7Ctx::real_ip`] unless [`L7Ctx::is_whitelisted`].
///
/// Direct non-CDN connections were already checked against `ip_blacklist` at Pre-TLS before TLS
/// handshake, so this filter only runs the binary search when `conn.is_trusted_cdn` is true
/// (catching blacklisted buyers arriving through Cloudflare).
#[derive(Debug, Clone)]
pub struct L7BlacklistFilter {
    ip_blacklist: Arc<IpSet>,
}

impl L7BlacklistFilter {
    pub fn new(ip_blacklist: Arc<IpSet>) -> Self {
        Self { ip_blacklist }
    }
}

impl L7Filter for L7BlacklistFilter {
    #[inline]
    fn apply<B>(&self, _req: &mut Request<B>, ctx: &mut L7Ctx<'_>) -> L7Verdict {
        if ctx.is_whitelisted {
            return L7Verdict::Continue;
        }

        if ctx.conn.is_trusted_cdn && self.ip_blacklist.contains(ctx.real_ip) {
            return L7Verdict::respond(plain_error_response(
                StatusCode::FORBIDDEN,
                Bytes::from_static(b"403 Forbidden\n"),
            ));
        }

        L7Verdict::Continue
    }
}
