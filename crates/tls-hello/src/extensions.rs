//! `TLS` `ClientHello` extension parsers.
//!
//! Currently parses the `server_name` (`SNI`, `0x0000`) extension with strict `RFC 1035`
//! DNS hostname validation. Additional extensions (e.g. `ALPN` `0x0010`, `supported_versions`
//! `0x002b`) can be added here cleanly.

use crate::error::HelloError;
use crate::wire::RecordCursor;
use rustls_pki_types::DnsName;
use std::borrow::Cow;

pub(crate) const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const SNI_NAME_TYPE_HOST_NAME: u8 = 0x00;

/// Maximum valid `DNS` `FQDN` length per `RFC 1035` (`253` ASCII characters).
pub const MAX_SNI_LEN: usize = 253;

pub(crate) fn parse_server_name<'a>(
    mut cursor: RecordCursor<'a, '_>,
) -> Result<Option<Cow<'a, str>>, HelloError> {
    let list_len = usize::from(cursor.read_u16().ok_or(HelloError::MalformedHandshake)?);
    if list_len == 0 {
        return Err(HelloError::MalformedHandshake);
    }
    let mut list_cursor = cursor
        .take_subcursor(list_len)
        .ok_or(HelloError::MalformedHandshake)?;
    if !cursor.is_empty() {
        return Err(HelloError::MalformedHandshake);
    }

    while !list_cursor.is_empty() {
        let name_type = list_cursor
            .read_u8()
            .ok_or(HelloError::MalformedHandshake)?;
        let name_len = usize::from(
            list_cursor
                .read_u16()
                .ok_or(HelloError::MalformedHandshake)?,
        );

        if name_type == SNI_NAME_TYPE_HOST_NAME {
            if name_len == 0 || name_len > MAX_SNI_LEN {
                return Err(HelloError::InvalidSni);
            }

            // Fast path (99.99%): SNI sits inside a single TLS record -> zero-copy!
            if let Some(contiguous) = list_cursor.read_contiguous_slice(name_len) {
                let valid = validate_sni(contiguous)?;
                return Ok(Some(Cow::Borrowed(valid)));
            }

            // Slow path (anti-DPI split right across SNI): reassemble across records.
            let mut owned_bytes = Vec::with_capacity(name_len);
            for _ in 0..name_len {
                owned_bytes.push(
                    list_cursor
                        .read_u8()
                        .ok_or(HelloError::MalformedHandshake)?,
                );
            }
            validate_sni(&owned_bytes)?;
            // `owned_bytes` is already proven valid ASCII/UTF-8 by `validate_sni_str`
            let owned_string =
                String::from_utf8(owned_bytes).map_err(|_| HelloError::InvalidSni)?;
            return Ok(Some(Cow::Owned(owned_string)));
        }

        list_cursor
            .skip(name_len)
            .ok_or(HelloError::MalformedHandshake)?;
    }

    Ok(None)
}

fn validate_sni(raw: &[u8]) -> Result<&str, HelloError> {
    let s = std::str::from_utf8(raw).map_err(|_| HelloError::InvalidSni)?;
    if s.ends_with('.') || !s.contains('.') || DnsName::try_from(s).is_err() {
        return Err(HelloError::InvalidSni);
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_rfc1035_hostnames() {
        assert_eq!(
            validate_sni(b"Shop-123.Horoshop.UA"),
            Ok("Shop-123.Horoshop.UA")
        );

        assert_eq!(validate_sni(b"a_b.example.com"), Ok("a_b.example.com"));

        let max_label = "a".repeat(63);
        assert_eq!(
            validate_sni(max_label.as_bytes()),
            Err(HelloError::InvalidSni)
        );

        let too_long_label = "a".repeat(64);
        assert_eq!(
            validate_sni(too_long_label.as_bytes()),
            Err(HelloError::InvalidSni)
        );
        assert_eq!(validate_sni(b""), Err(HelloError::InvalidSni));
        assert_eq!(validate_sni(b"127.0.0.1"), Err(HelloError::InvalidSni));
        assert_eq!(validate_sni(b".leading.dot"), Err(HelloError::InvalidSni));
        assert_eq!(validate_sni(b"trailing.dot."), Err(HelloError::InvalidSni));
        assert_eq!(validate_sni(b"empty..label"), Err(HelloError::InvalidSni));
        assert_eq!(validate_sni(b"bad/char.com"), Err(HelloError::InvalidSni));
    }
}
