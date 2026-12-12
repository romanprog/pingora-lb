use std::net::IpAddr;
use std::sync::Arc;

use hyper::Request;
use hyper::header::{HeaderName, HeaderValue};

use crate::ip_set::IpSet;
use crate::pipeline::{L7Ctx, L7Filter, L7Verdict};

const HDR_X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
const HDR_TRUE_CLIENT_IP: HeaderName = HeaderName::from_static("true-client-ip");
const HDR_X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const HDR_X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const HDR_CF_CONNECTING_IP: HeaderName = HeaderName::from_static("cf-connecting-ip");
const HDR_CF_IPCOUNTRY: HeaderName = HeaderName::from_static("cf-ipcountry");
const HDR_REQUEST_ID: HeaderName = HeaderName::from_static("requestid");
const HDR_X_WHITELISTED: HeaderName = HeaderName::from_static("x-whitelisted");

/// Reserved edge identity/challenge headers that tenant `ShopSpec` maps must never overwrite.
pub fn is_reserved_edge_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "x-real-ip"
            | "true-client-ip"
            | "x-forwarded-for"
            | "x-forwarded-proto"
            | "cf-connecting-ip"
            | "cf-ipcountry"
            | "requestid"
            | "x-whitelisted"
            | "x-country-code"
            | "x-horoshop-challenge"
            | "x-horoshop-challenge-hard"
    )
}

/// Enforces the Cloudflare client-IP trust boundary, evaluates the unified `ip_whitelist`,
/// and immediately writes trusted edge identity headers (`x-real-ip`, `x-forwarded-for`,
/// `x-forwarded-proto`, `requestid`, `x-whitelisted`) onto `req`.
#[derive(Debug, Clone)]
pub struct RealIpFilter {
    ip_whitelist: Arc<IpSet>,
}

impl RealIpFilter {
    pub fn new(ip_whitelist: Arc<IpSet>) -> Self {
        Self { ip_whitelist }
    }
}

impl L7Filter for RealIpFilter {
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
        ctx.is_whitelisted = self.ip_whitelist.contains(real_ip);

        if let Ok(ip_val) = HeaderValue::from_str(&real_ip.to_string()) {
            headers.insert(HDR_X_REAL_IP, ip_val.clone());
            headers.insert(HDR_X_FORWARDED_FOR, ip_val);
        }

        let proto = if ctx.is_https {
            HeaderValue::from_static("https")
        } else {
            HeaderValue::from_static("http")
        };
        headers.insert(HDR_X_FORWARDED_PROTO, proto);

        if !headers.contains_key(HDR_REQUEST_ID)
            && let Ok(trace_val) = HeaderValue::from_str(&ctx.conn.trace_id)
        {
            headers.insert(HDR_REQUEST_ID, trace_val);
        }

        let wl_val = if ctx.is_whitelisted {
            HeaderValue::from_static("true")
        } else {
            HeaderValue::from_static("false")
        };
        headers.insert(HDR_X_WHITELISTED, wl_val);

        L7Verdict::Continue
    }
}
