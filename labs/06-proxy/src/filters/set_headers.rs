use hyper::Request;
use hyper::header::{HeaderName, HeaderValue};

use crate::pipeline::{L7Ctx, L7Filter, L7Verdict};

/// Generic header-injection filter compiled from dynamic `map<string, string>` payloads sent by MCP.
///
/// Header names and values are validated once on the gRPC ingestion thread via
/// [`HeaderName::from_bytes`] and [`HeaderValue::from_str`], so hot-path execution only clones
/// pre-validated `Bytes`-backed handles with zero syntax checks.
#[derive(Debug, Clone)]
pub struct SetHeadersFilter {
    headers: Box<[(HeaderName, HeaderValue)]>,
}

impl SetHeadersFilter {
    pub fn new(headers: Vec<(HeaderName, HeaderValue)>) -> Self {
        Self {
            headers: headers.into_boxed_slice(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.headers.is_empty()
    }
}

impl L7Filter for SetHeadersFilter {
    #[inline]
    fn apply<B>(&self, req: &mut Request<B>, _ctx: &mut L7Ctx<'_>) -> L7Verdict {
        let map = req.headers_mut();
        for (name, val) in &self.headers {
            map.insert(name.clone(), val.clone());
        }
        L7Verdict::Continue
    }
}
