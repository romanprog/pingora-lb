//! Synchronous pre-SSL `TLS` `ClientHello` and `SNI` inspector.
//!
//! Ported from `hlb::sni` into a pure `&[u8]` parser with no async or stream dependencies.
//! Supports both single-record `ClientHello`s (fast path) and `RFC 8446` §5.1 multi-record
//! fragmented `ClientHello`s (including anti-DPI splits across the `SNI` bytes), parsing
//! in-place on the stack and allocating only a single `Arc<str>` for the validated `SNI`.
//!
//! # Module Layout
//! - `error`: [`HelloError`] domain error type and `Display` / `Error` impls.
//! - `wire`: Encapsulated zero-copy cursor over one or more record payload slices.
//! - `record`: Outer TLS Record framing (`0x16`, legacy version, stack-only fragment collection).
//! - `handshake`: `ClientHello` handshake header, body parsing, and duplicate-SNI rejection.
//! - `extensions`: Extension parsers (currently `SNI` `0x0000` + `rustls-pki-types` FQDN validation).

mod error;
mod extensions;
mod handshake;
mod ja4;
mod record;
mod wire;
pub use error::HelloError;
pub use extensions::MAX_SNI_LEN;
pub use handshake::MAX_CLIENT_HELLO_HANDSHAKE_BYTES;
pub use record::{MAX_HANDSHAKE_RECORDS, MAX_TLS_RECORD_PAYLOAD};
use std::sync::Arc;

/// Incremental inspection outcome for a non-consuming pre-SSL parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectStatus<T> {
    Complete(T),
    Incomplete { min_needed: Option<usize> },
}

/// Parsed `TLS` `ClientHello` metadata extracted from the wire buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloInfo {
    /// Validated ASCII `FQDN` from the `server_name` (`SNI`) extension (wire casing preserved).
    pub sni: Arc<str>,
    /// `ClientHello.legacy_version` field (e.g. `0x0303` for TLS 1.2 / TLS 1.3).
    pub tls_version: u16,
}

/// Inspects a `TLS` `ClientHello` without consuming bytes (the full buffer must still be passed to `rustls`).
///
/// Requires a valid `FQDN` `SNI` extension; returns [`HelloError::MissingSni`] if absent.
/// Fails fast on non-TLS prefixes (e.g. plaintext HTTP) even before 5 bytes arrive, and
/// returns [`InspectStatus::Incomplete`] with a lower-bound `min_needed` hint whenever
/// more bytes are required from the socket.
pub fn inspect_client_hello(buf: &[u8]) -> Result<InspectStatus<ClientHelloInfo>, HelloError> {
    record::inspect_records(buf)
}

/// Computes the 36-character FoxIO `JA4` fingerprint from an already complete `ClientHello` buffer.
pub fn compute_ja4(buf: &[u8]) -> Result<Arc<str>, HelloError> {
    record::extract_ja4(buf)
}

/// Validates that `s` is a valid multi-label `DNS` `FQDN` without a trailing dot or IP literal.
pub fn is_valid_fqdn(s: &str) -> Result<(), HelloError> {
    extensions::validate_sni(s)
}
