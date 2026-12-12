use hyper::Request;

use crate::pipeline::{L7Ctx, L7Filter, L7Verdict, SelectedUpstream};

const ACME_PREFIX: &[u8] = b"/.well-known/acme-challenge/";

/// Routes Let's Encrypt HTTP-01 challenges and MCP domain-ownership checks (`mcp-check-{id}`)
/// directly to `SelectedUpstream::TechMcpApi` (`mcp-api:8088`).
///
/// Runs in `pre_shop_l7` **before** shop lookup (`404`) and shop `Blocked`/`Maintenance` gates
/// so certificate issuance and renewal always succeed.
#[derive(Debug, Clone, Copy, Default)]
pub struct AcmeTechRouteFilter;

impl L7Filter for AcmeTechRouteFilter {
    #[inline]
    fn apply<B>(&self, req: &mut Request<B>, _ctx: &mut L7Ctx<'_>) -> L7Verdict {
        if req
            .uri()
            .path()
            .as_bytes()
            .get(..ACME_PREFIX.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(ACME_PREFIX))
        {
            return L7Verdict::Route(SelectedUpstream::TechMcpApi);
        }
        L7Verdict::Continue
    }
}
