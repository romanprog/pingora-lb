//! `TLS` `ClientHello` handshake header and body parser (`RFC 5246` / `RFC 8446`).

use crate::ClientHelloInfo;
use crate::error::HelloError;
use crate::extensions::{self, TLS_EXT_SERVER_NAME};
use crate::wire::RecordCursor;
use std::sync::Arc;

pub(crate) const TLS_HANDSHAKE_HEADER_LEN: usize = 4;
pub(crate) const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;

/// Maximum reassembled `ClientHello` handshake size across `TLS` records (`32 KiB`).
pub const MAX_CLIENT_HELLO_HANDSHAKE_BYTES: usize = 32_768;

pub(crate) fn parse_total_len(header: [u8; 4]) -> Result<usize, HelloError> {
    if header[0] != TLS_HANDSHAKE_CLIENT_HELLO {
        return Err(HelloError::MalformedHandshake);
    }
    let hs_len =
        (usize::from(header[1]) << 16) | (usize::from(header[2]) << 8) | usize::from(header[3]);
    let total = TLS_HANDSHAKE_HEADER_LEN + hs_len;
    if total > MAX_CLIENT_HELLO_HANDSHAKE_BYTES {
        return Err(HelloError::RecordTooLarge);
    }
    Ok(total)
}

pub(crate) fn parse_client_hello(
    chunks: &[&[u8]],
    hs_total: usize,
) -> Result<ClientHelloInfo, HelloError> {
    let mut hs_cursor = RecordCursor::new(chunks, hs_total);

    let msg_type = hs_cursor.read_u8().ok_or(HelloError::MalformedHandshake)?;
    if msg_type != TLS_HANDSHAKE_CLIENT_HELLO {
        return Err(HelloError::MalformedHandshake);
    }
    let hs_len = hs_cursor.read_u24().ok_or(HelloError::MalformedHandshake)?;
    let mut cursor = hs_cursor
        .take_subcursor(hs_len)
        .ok_or(HelloError::MalformedHandshake)?;

    // client_version / legacy_version (2) + random (32)
    let tls_version = cursor.read_u16().ok_or(HelloError::MalformedHandshake)?;
    cursor.skip(32).ok_or(HelloError::MalformedHandshake)?;

    // legacy_session_id (1-byte length <= 32)
    let session_id_len = usize::from(cursor.read_u8().ok_or(HelloError::MalformedHandshake)?);
    if session_id_len > 32 {
        return Err(HelloError::MalformedHandshake);
    }
    cursor
        .skip(session_id_len)
        .ok_or(HelloError::MalformedHandshake)?;

    // cipher_suites (2-byte length, non-empty, multiple of 2)
    let cipher_suites_len = usize::from(cursor.read_u16().ok_or(HelloError::MalformedHandshake)?);
    if cipher_suites_len == 0 || cipher_suites_len % 2 != 0 {
        return Err(HelloError::MalformedHandshake);
    }
    cursor
        .skip(cipher_suites_len)
        .ok_or(HelloError::MalformedHandshake)?;

    // legacy_compression_methods (1-byte length >= 1)
    let compression_len = usize::from(cursor.read_u8().ok_or(HelloError::MalformedHandshake)?);
    if compression_len == 0 {
        return Err(HelloError::MalformedHandshake);
    }
    cursor
        .skip(compression_len)
        .ok_or(HelloError::MalformedHandshake)?;

    // Extensions block is optional in legacy TLS; reject since SNI is required.
    if cursor.is_empty() {
        return Err(HelloError::MissingSni);
    }

    let extensions_len = usize::from(cursor.read_u16().ok_or(HelloError::MalformedHandshake)?);
    let mut ext_cursor = cursor
        .take_subcursor(extensions_len)
        .ok_or(HelloError::MalformedHandshake)?;
    if !cursor.is_empty() {
        return Err(HelloError::MalformedHandshake);
    }

    let mut sni: Option<Arc<str>> = None;

    while !ext_cursor.is_empty() {
        let ext_type = ext_cursor
            .read_u16()
            .ok_or(HelloError::MalformedHandshake)?;
        let ext_len = usize::from(
            ext_cursor
                .read_u16()
                .ok_or(HelloError::MalformedHandshake)?,
        );
        let ext_data = ext_cursor
            .take_subcursor(ext_len)
            .ok_or(HelloError::MalformedHandshake)?;

        if ext_type == TLS_EXT_SERVER_NAME {
            if sni.is_some() {
                // RFC 8446 §4.2: duplicate extensions are illegal (prevents SNI smuggling!)
                return Err(HelloError::MalformedHandshake);
            }
            sni = Some(extensions::parse_server_name(ext_data)?);
        }
    }

    let sni = sni.ok_or(HelloError::MissingSni)?;
    Ok(ClientHelloInfo { sni, tls_version })
}
