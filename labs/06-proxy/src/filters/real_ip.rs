use std::net::IpAddr;
use std::sync::Arc;

use hyper::Request;
use hyper::header::HeaderName;

use crate::ip_set::IpSet;
use crate::pipeline::{ClientFlags, L7Ctx, L7Filter, L7Verdict};

const HDR_X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
const HDR_TRUE_CLIENT_IP: HeaderName = HeaderName::from_static("true-client-ip");
const HDR_X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const HDR_CF_CONNECTING_IP: HeaderName = HeaderName::from_static("cf-connecting-ip");
const HDR_CF_IPCOUNTRY: HeaderName = HeaderName::from_static("cf-ipcountry");

/// Enforces the Cloudflare client-IP trust boundary and populates [`L7Ctx::real_ip`] + [`L7Ctx::flags`].
///
/// 1. Strips untrusted incoming identity headers (`x-real-ip`, `true-client-ip`).
/// 2. If `conn.is_trusted_cdn`, extracts the buyer IP from `cf-connecting-ip` (falling back to TCP peer IP).
/// 3. If `!conn.is_trusted_cdn`, strips `x-forwarded-for`, `cf-connecting-ip`, and `cf-ipcountry`,
///    and uses `conn.peer_addr.ip()`.
/// 4. Sets `ClientFlags::WHITELISTED` and `ClientFlags::BOT_WHITELISTED` bitflags without short-circuiting.
#[derive(Debug, Clone)]
pub struct RealIpAndFlagsFilter {
    ip_whitelist: Arc<IpSet>,
    bot_whitelist: Arc<IpSet>,
}

impl RealIpAndFlagsFilter {
    pub fn new(ip_whitelist: Arc<IpSet>, bot_whitelist: Arc<IpSet>) -> Self {
        Self {
            ip_whitelist,
            bot_whitelist,
        }
    }
}

impl L7Filter for RealIpAndFlagsFilter {
    #[inline]
    fn apply<B>(&self, req: &mut Request<B>, ctx: &mut L7Ctx<'_>) -> L7Verdict {
        let headers = req.headers_mut();
        headers.remove(HDR_X_REAL_IP);
        headers.remove(HDR_TRUE_CLIENT_IP);

        let real_ip = if ctx.conn.is_trusted_cdn {
            headers
                .get(HDR_CF_CONNECTING_IP)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<IpAddr>().ok())
                .unwrap_or_else(|| ctx.conn.peer_addr.ip())
        } else {
            headers.remove(HDR_X_FORWARDED_FOR);
            headers.remove(HDR_CF_CONNECTING_IP);
            headers.remove(HDR_CF_IPCOUNTRY);
            ctx.conn.peer_addr.ip()
        };

        ctx.real_ip = real_ip;

        if self.ip_whitelist.contains(real_ip) {
            ctx.flags |= ClientFlags::WHITELISTED;
        }
        if self.bot_whitelist.contains(real_ip) {
            ctx.flags |= ClientFlags::BOT_WHITELISTED;
        }

        L7Verdict::Continue
    }
}
