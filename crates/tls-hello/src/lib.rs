//! Zero-copy synchronous pre-SSL `TLS` `ClientHello` and `SNI` inspector.
//!
//! Ported from `hlb::sni` into a pure `&[u8]` parser with zero heap allocations and no
//! async or stream dependencies. Supports both single-record `ClientHello`s (fast path)
//! and `RFC 8446` §5.1 multi-record fragmented `ClientHello`s while borrowing `sni`
//! directly from the caller's input buffer.
//!
//! # Module Layout
//! - `error`: [`HelloError`] domain error type and `Display` / `Error` impls.
//! - `wire`: Encapsulated zero-copy cursor over one or more record payload slices.
//! - `record`: Outer TLS Record framing (`0x16`, legacy version, fragment collection).
//! - `handshake`: `ClientHello` handshake header and body parsing.
//! - `extensions`: Extension parsers (currently `SNI` `0x0000` + `RFC 1035` DNS validation).

mod error;
mod extensions;
mod handshake;
mod record;
mod wire;
pub use error::HelloError;
pub use extensions::MAX_SNI_LEN;
pub use handshake::MAX_CLIENT_HELLO_HANDSHAKE_BYTES;
pub use record::{MAX_HANDSHAKE_RECORDS, MAX_TLS_RECORD_PAYLOAD};
use std::borrow::Cow;

/// Incremental inspection outcome for a non-consuming pre-SSL parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectStatus<T> {
    Complete(T),
    Incomplete { min_needed: Option<usize> },
}

/// Zero-copy view of a `TLS` `ClientHello` borrowing directly from the input buffer `'a`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloInfo<'a> {
    pub sni: Option<Cow<'a, str>>,
    pub tls_version: u16,
}

/// Inspects a `TLS` `ClientHello` without consuming bytes (the full buffer must still be passed to `rustls`).
///
/// Fails fast on non-TLS prefixes (e.g. plaintext HTTP) even before 5 bytes arrive.
/// Returns [`InspectStatus::Incomplete`] with a lower-bound `min_needed` hint whenever
/// more bytes are required from the socket.
pub fn inspect_client_hello(buf: &[u8]) -> Result<InspectStatus<ClientHelloInfo<'_>>, HelloError> {
    record::inspect_records(buf)
}

pub fn is_valid_fqdn(s: &str) -> Result<(), HelloError> {
    extensions::validate_sni(s)
}
