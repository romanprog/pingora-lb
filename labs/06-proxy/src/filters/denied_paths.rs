use std::sync::Arc;

use bytes::Bytes;
use hyper::{Request, StatusCode};

use crate::filters::plain_error_response;
use crate::pipeline::{L7Ctx, L7Filter, L7Verdict};

/// Hard edge `403 Forbidden` for internal or sensitive URL prefixes (e.g. `/horoshop_services/`).
/// Matches case-insensitively on ASCII prefix bytes.
#[derive(Debug, Clone)]
pub struct DeniedPathsFilter {
    prefixes: Box<[Arc<str>]>,
}

impl DeniedPathsFilter {
    pub fn new<I, S>(raw_prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let prefixes: Vec<Arc<str>> = raw_prefixes
            .into_iter()
            .filter(|s| !s.as_ref().is_empty())
            .map(|s| Arc::from(s.as_ref().to_ascii_lowercase()))
            .collect();
        Self {
            prefixes: prefixes.into_boxed_slice(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.prefixes.is_empty()
    }
}

impl L7Filter for DeniedPathsFilter {
    #[inline]
    fn apply<B>(&self, req: &mut Request<B>, _ctx: &mut L7Ctx<'_>) -> L7Verdict {
        let path = req.uri().path();
        for pfx in &self.prefixes {
            if path
                .as_bytes()
                .get(..pfx.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(pfx.as_bytes()))
            {
                return L7Verdict::Respond(plain_error_response(
                    StatusCode::FORBIDDEN,
                    Bytes::from_static(b"403 Forbidden\n"),
                ));
            }
        }
        L7Verdict::Continue
    }
}
