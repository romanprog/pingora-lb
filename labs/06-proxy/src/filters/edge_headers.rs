use hyper::Request;
use hyper::header::{HeaderName, HeaderValue};

use crate::pipeline::{ChallengeMode, ClientFlags, L7Ctx, L7Filter, L7Verdict};

const HDR_X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
const HDR_X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const HDR_X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const HDR_REQUEST_ID: HeaderName = HeaderName::from_static("requestid");
const HDR_BOT_WHITELISTED: HeaderName = HeaderName::from_static("x-bot-whitelisted");
const HDR_CHALLENGE_SOFT: HeaderName = HeaderName::from_static("x-horoshop-challenge");
const HDR_CHALLENGE_HARD: HeaderName = HeaderName::from_static("x-horoshop-challenge-hard");

/// Outgoing edge-to-upstream header filter running at the end of the request pipeline.
///
/// Writes per-visitor runtime values (`ctx.real_ip`, `conn.trace_id`, `ctx.challenge`) that
/// cannot be pre-baked in MCP shop configuration because they vary per connection/request.
#[derive(Debug, Clone, Copy, Default)]
pub struct MandatoryHeadersFilter;

impl L7Filter for MandatoryHeadersFilter {
    #[inline]
    fn apply<B>(&self, req: &mut Request<B>, ctx: &mut L7Ctx<'_>) -> L7Verdict {
        let headers = req.headers_mut();

        if let Ok(ip_val) = HeaderValue::from_str(&ctx.real_ip.to_string()) {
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

        let bot_wl = if ctx.flags.contains(ClientFlags::BOT_WHITELISTED) {
            HeaderValue::from_static("true")
        } else {
            HeaderValue::from_static("false")
        };
        headers.insert(HDR_BOT_WHITELISTED, bot_wl);

        headers.remove(HDR_CHALLENGE_SOFT);
        headers.remove(HDR_CHALLENGE_HARD);
        match ctx.challenge {
            ChallengeMode::None => {}
            ChallengeMode::Soft => {
                headers.insert(HDR_CHALLENGE_SOFT, HeaderValue::from_static("true"));
            }
            ChallengeMode::Hard => {
                headers.insert(HDR_CHALLENGE_HARD, HeaderValue::from_static("true"));
            }
        }

        L7Verdict::Continue
    }
}
